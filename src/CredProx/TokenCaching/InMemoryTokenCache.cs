using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.ExceptionServices;
using CredProx.Abstractions;
using Microsoft.Extensions.Options;

namespace CredProx;

/// <summary>
/// The default in-memory <see cref="ITokenCache"/>:
/// single-flight per <c>(credential, partition)</c> key, early refresh before expiry, and a
/// short negative cache on failure. All state transitions for a key happen under that key's
/// lock, and at most one fetch per key is in flight at a time.
/// </summary>
[Experimental("CREDPROX001")]
public sealed class InMemoryTokenCache : ITokenCache
{
    private readonly ConcurrentDictionary<TokenCacheKey, KeyState> _states = new();
    private readonly TokenCacheOptions _options;
    private readonly TimeProvider _time;
    private int _nextSweepAt;

    /// <summary>
    /// Keys the cache currently tracks. Witness for the tracked-key bound test (the
    /// <c>PendingShiftBytes</c>/<c>FrameCopyBytes</c> house pattern): the bound sweeps
    /// content-free entries once the table passes <see cref="TokenCacheOptions.MaxTrackedKeys"/>
    /// so live keys may hold the count above the option.
    /// </summary>
    internal int TrackedKeyCount => _states.Count;

    /// <summary>
    /// Creates the cache.
    /// </summary>
    /// <param name="options">The cache behaviour options.</param>
    /// <param name="time">The time source used for all expiry decisions.</param>
    public InMemoryTokenCache(IOptions<TokenCacheOptions> options, TimeProvider time)
    {
        ArgumentNullException.ThrowIfNull(options);
        _options = options.Value;
        _time = time ?? throw new ArgumentNullException(nameof(time));
    }

    /// <inheritdoc />
    /// <summary>
    /// The pre-fingerprint shape of the cache fetch, kept so published callers bind
    /// unchanged; the fingerprint is null, the unpartitioned-options key.
    /// </summary>
    public ValueTask<string> GetTokenAsync(
        string credential,
        string? partition,
        Func<CancellationToken, ValueTask<(string Value, DateTimeOffset ExpiresAt)>> acquire,
        CancellationToken cancellationToken)
        => GetTokenAsync(credential, partition, acquire, cancellationToken, null);

    /// <summary>
    /// The pre-fingerprint shape of the invalidation; a null fingerprint drops every
    /// fingerprint under the key.
    /// </summary>
    public void Invalidate(string credential, string? partition) => Invalidate(credential, partition, null);

    /// <summary>
    /// Returns the cached token for the key, fetching once under concurrency, or throws
    /// the negatively cached failure; <paramref name="fingerprint"/> is the bound-options
    /// digest that separates reloads of the same credential.
    /// </summary>
    public ValueTask<string> GetTokenAsync(
        string credential,
        string? partition,
        Func<CancellationToken, ValueTask<(string Value, DateTimeOffset ExpiresAt)>> acquire,
        CancellationToken cancellationToken,
        string? fingerprint)
    {
        // Not async itself: the fingerprint is only needed for the key, so it stays out of
        // the state machine every queued waiter boxes. Argument errors still surface as a
        // faulted ValueTask, as they did from the async method.
        if (credential is null)
        {
            return ValueTask.FromException<string>(new ArgumentNullException(nameof(credential)));
        }

        if (acquire is null)
        {
            return ValueTask.FromException<string>(new ArgumentNullException(nameof(acquire)));
        }

        var state = _states.GetOrAdd(new TokenCacheKey(credential, partition, fingerprint), static _ => new KeyState());
        return GetTokenAsync(state, credential, partition, acquire, cancellationToken);
    }

    // Kept whole: the gate wait, the sequence and generation snapshots and the shared fetch form one single-flight critical section that reads top to bottom.
    private async ValueTask<string> GetTokenAsync(
        KeyState state,
        string credential,
        string? partition,
        Func<CancellationToken, ValueTask<(string Value, DateTimeOffset ExpiresAt)>> acquire,
        CancellationToken cancellationToken)
    {
        // Fast path: a fresh token is served without touching the gate.
        lock (state.Sync)
        {
            if (Serve(state) is { } cached)
            {
                CredProxDiagnostics.RecordCacheResult(credential, hit: true);
                return cached;
            }
        }

        // One gate wait per key: the first caller fetches, everyone else waits on the gate
        // and then reads the result the fetcher stored. The fetch itself runs with
        // CancellationToken.None, so cancelling one waiter never cancels the shared fetch.
        // One hoisted long holds two snapshots in turn — the fetch sequence across the gate
        // wait, then the generation across the fetch — so every queued waiter's state
        // machine box carries one field, not two.
        var snapshot = Volatile.Read(ref state.Sequence);
        await state.Gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            lock (state.Sync)
            {
                if (Serve(state) is { } cached)
                {
                    CredProxDiagnostics.RecordCacheResult(credential, hit: true);
                    return cached;
                }

                // A fetch landed while this waiter queued: take its result instead of
                // fetching again, even when the token is already due on arrival.
                if (Volatile.Read(ref state.Sequence) != snapshot)
                {
                    if (state.Token is { } stored)
                    {
                        CredProxDiagnostics.RecordCacheResult(credential, hit: true);
                        return stored.Value;
                    }

                    if (state.Failure is { } failed)
                    {
                        ExceptionDispatchInfo.Capture(failed.Error).Throw();
                    }
                }
            }

            CredProxDiagnostics.RecordCacheResult(credential, hit: false);

            snapshot = Volatile.Read(ref state.Generation);
            var startedAt = _time.GetUtcNow();
            string value;
            DateTimeOffset expiresAt;
            Exception? error = null;
            var fetchStart = Stopwatch.GetTimestamp();
            using (var activity = CredProxDiagnostics.ActivitySource.StartActivity("token.fetch"))
            {
                activity?.SetTag("credprox.credential", credential);
                activity?.SetTag("credprox.partition", partition);
                try
                {
                    (value, expiresAt) = await acquire(CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    value = string.Empty;
                    expiresAt = default;
                    error = ex;
                }
            }

            CredProxDiagnostics.RecordFetch(
                credential, success: error is null, Stopwatch.GetElapsedTime(fetchStart).TotalSeconds);

            lock (state.Sync)
            {
                // A concurrent Invalidate bumped the generation: this fetch predates it, so
                // its result is dropped and the next caller refetches.
                if (state.Generation == snapshot)
                {
                    if (error is null)
                    {
                        state.Token = new CachedToken(value, ComputeRefreshAt(startedAt, expiresAt));
                        state.Failure = null;
                    }
                    else
                    {
                        // Every failure is held for the negative TTL, a rejected malformed
                        // response (TokenValidationException) included: an endpoint that keeps
                        // answering badly is not called again, with the client secret, on
                        // every request until the TTL passes.
                        state.Failure = new CachedFailure(error, _time.GetUtcNow() + _options.NegativeCacheTtl);
                        state.Token = null;
                    }

                    state.Sequence++;
                }
            }

            // A store is where the table grew, so the bound check rides here — amortized
            // never on a cache hit.
            SweepIfNeeded();

            // This waiter asked to be cancelled: hand back its cancellation, but the result
            // above is already stored for the waiters that stayed.
            cancellationToken.ThrowIfCancellationRequested();

            if (error is not null)
            {
                ExceptionDispatchInfo.Capture(error).Throw();
            }

            return value;
        }
        finally
        {
            state.Gate.Release();
        }
    }

    /// <inheritdoc />
    public void Invalidate(string credential, string? partition, string? fingerprint)
    {
        ArgumentNullException.ThrowIfNull(credential);

        // Enumerated live rather than through a Keys snapshot, which copies every key twice
        // per call. A pair a concurrent sweep just removed is detached: bumping it is
        // harmless, as for any caller already holding a removed KeyState.
        foreach (var (key, state) in _states)
        {
            if (key.Credential != credential || key.Partition != partition)
            {
                continue;
            }

            if (fingerprint is not null && key.Fingerprint != fingerprint)
            {
                continue;
            }

            lock (state.Sync)
            {
                state.Generation++;
                state.Token = null;
                state.Failure = null;
            }
        }
    }

    /// <inheritdoc />
    public bool TryInvalidate(string credential, string? partition, string value, TimeSpan minimumInterval)
    {
        ArgumentNullException.ThrowIfNull(credential);
        ArgumentNullException.ThrowIfNull(value);

        var now = _time.GetUtcNow();
        var refreshed = true;
        foreach (var (key, state) in _states)
        {
            if (key.Credential != credential || key.Partition != partition)
            {
                continue;
            }

            lock (state.Sync)
            {
                // An entry that no longer holds the rejected value was already replaced (or is
                // being refetched): the next acquire serves the newer token without a fetch.
                if (state.Token is not { } token || !string.Equals(token.Value, value, StringComparison.Ordinal))
                {
                    continue;
                }

                if (now - state.ForcedAt < minimumInterval)
                {
                    refreshed = false;
                    continue;
                }

                state.ForcedAt = now;
                state.Generation++;
                state.Token = null;
                state.Failure = null;
            }
        }

        return refreshed;
    }

    /// <summary>
    /// Drops entries that hold nothing servable once the table passes
    /// <see cref="TokenCacheOptions.MaxTrackedKeys"/> (audit NV8: the partition dimension
    /// is caller-influenced, and an entry lived forever once created). Amortized: the
    /// next sweep is armed a fraction of the cap ahead, so serving never pays a per-fetch
    /// scan. An entry is kept when it still answers a caller without a fetch — a token
    /// before its refresh point, a failure inside the negative TTL — or when a fetch for
    /// it is in flight (its gate held); so the sweep changes what the cache can serve by
    /// nothing at all: everything dropped would have refetched anyway. A caller that
    /// already holds a removed KeyState races harmlessly — it serves or stores into a
    /// detached state whose result is still a valid token for its own waiters, and a
    /// fresh <c>GetOrAdd</c> starts a clean miss; a generation is only protective while a
    /// fetch is in flight, and those are never dropped. <c>MaxTrackedKeys = 0</c>
    /// disables the sweep entirely.
    /// </summary>
    private void SweepIfNeeded()
    {
        var cap = _options.MaxTrackedKeys;
        var count = _states.Count;
        if (cap == 0 || count <= cap || count < Volatile.Read(ref _nextSweepAt))
        {
            return;
        }

        Volatile.Write(ref _nextSweepAt, count + Math.Max(16, cap / 16));
        var now = _time.GetUtcNow();
        foreach (var (key, state) in _states)
        {
            if (state.Gate.CurrentCount == 0)
            {
                continue; // a fetch in flight: its result belongs to this key's waiters
            }

            lock (state.Sync)
            {
                if (state.Gate.CurrentCount == 0
                    || state.Token is { } token && now < token.RefreshAt
                    || state.Failure is { } failure && now < failure.Until)
                {
                    continue; // still serving, still negatively caching, or just refetched
                }

                _states.TryRemove(key, out _);
            }
        }
    }

    /// <summary>
    /// Returns a cached token when one is valid, rethrows a negatively cached failure, or
    /// returns <see langword="null"/> when a fetch is needed. The caller must hold
    /// <c>state.Sync</c>.
    /// </summary>
    private string? Serve(KeyState state)
    {
        var now = _time.GetUtcNow();
        if (state.Token is { } token && now < token.RefreshAt)
        {
            return token.Value;
        }

        if (state.Failure is { } failure && now < failure.Until)
        {
            ExceptionDispatchInfo.Capture(failure.Error).Throw();
        }

        return null;
    }

    /// <summary>
    /// A token is served while <c>now &lt; min(started + lifetime × RefreshFraction
    /// ExpiresAt − Skew)</c> — whichever comes first.
    /// </summary>
    private DateTimeOffset ComputeRefreshAt(DateTimeOffset startedAt, DateTimeOffset expiresAt)
    {
        var refreshAt = startedAt + (expiresAt - startedAt) * _options.RefreshFraction;
        // expiresAt - Skew used to underflow the DateTimeOffset range for a year-1
        // expiry and threw ArgumentOutOfRangeException from inside the cache — outside every
        // provider catch filter, so the documented 502 mapping never happened. Floor at
        // DateTimeOffset.MinValue instead: such an entry simply reads as already due.
        // Defensive on its own — the JWT provider already rejects past absolute expiries.
        // Compared as expiresAt - MinValue (never negative, never overflows a TimeSpan) so an
        // arbitrarily large Skew — the option validates only non-negativity — cannot throw here.
        var skewBound = expiresAt - DateTimeOffset.MinValue < _options.Skew
            ? DateTimeOffset.MinValue
            : expiresAt - _options.Skew;
        return skewBound < refreshAt ? skewBound : refreshAt;
    }

    private readonly record struct TokenCacheKey(string Credential, string? Partition, string? Fingerprint);

    private sealed class KeyState
    {
        /// <summary>Protects every field below. Never held across an await.</summary>
        public readonly object Sync = new();

        /// <summary>Serializes fetches for this key; held across the fetch.</summary>
        public readonly SemaphoreSlim Gate = new(1, 1);

        public long Generation;

        /// <summary>When the entry was last force-dropped by a rejected token.</summary>
        public DateTimeOffset LastForcedDrop = DateTimeOffset.MinValue;

        /// <summary>Bumped on every stored fetch, so a waiter that queued behind a
        /// fetch can tell whether the result it is waiting for has landed.</summary>
        public long Sequence;

        public CachedToken? Token;

        public CachedFailure? Failure;

        /// <summary>When <see cref="TryInvalidate"/> last dropped this entry.</summary>
        public DateTimeOffset ForcedAt = DateTimeOffset.MinValue;
    }

    private sealed record CachedToken(string Value, DateTimeOffset RefreshAt);

    private sealed record CachedFailure(Exception Error, DateTimeOffset Until);
}

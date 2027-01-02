using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using CredProx.Abstractions;
using Microsoft.AspNetCore.Http;

namespace CredProx;

/// <summary>
/// The built-in <c>KeyPool</c> provider: round robin over the healthy keys of one
/// credential's pool. A key the vendor answered <c>429</c> for is cooled by
/// <see cref="KeyPoolResponseFeature"/> for the response's <c>Retry-After</c> (or the
/// pool's configured default); later requests skip cooled keys, and when every key is
/// cooling the request answers <c>429</c> with the shortest remaining <c>Retry-After</c>
/// and no vendor call is made. Cooldowns survive a configuration reload for the positions
/// whose secret reference did not change, and reset for a position whose reference did.
/// Keys are named by position everywhere — logs, metrics, audit — never by value.
/// </summary>
[Experimental("CREDPROX001")]
public sealed class KeyPoolProvider(TimeProvider time) : ICredentialProvider<KeyPoolOptions>
{
    /// <inheritdoc />
    public string Type => "KeyPool";

    private readonly TimeProvider _time = time ?? throw new ArgumentNullException(nameof(time));
    private readonly ConcurrentDictionary<string, Pool> _pools = new(StringComparer.Ordinal);

    /// <inheritdoc />
    public async ValueTask<string> GetCredentialAsync(
        KeyPoolOptions options,
        ISecretAccessor secrets,
        CredentialRequestContext context,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(secrets);
        ArgumentNullException.ThrowIfNull(context);
        if (options.Secrets.Count == 0)
        {
            throw new InvalidOperationException(
                $"The key-pool credential '{context.CredentialName}' has no Secrets configured.");
        }

        var pool = _pools.GetOrAdd(context.CredentialName, _ => new Pool());
        int position;
        lock (pool.Gate)
        {

            pool.Reconcile(options.Secrets);
            var now = _time.GetUtcNow();
            var healthy = new List<int>();
            for (var i = 0; i < pool.Slots.Count; i++)
            {
                if (pool.Slots[i].CooldownUntil is { } until && until > now)
                {
                    KeyPoolDiagnostics.RecordSkip(context.CredentialName, i);
                    continue;
                }

                healthy.Add(i);
            }

            if (healthy.Count == 0)
            {
                var shortest = pool.Slots
                    .Select(slot => slot.CooldownUntil!.Value - now)
                    .Min();
                if (shortest < TimeSpan.Zero)
                {
                    shortest = TimeSpan.Zero;
                }

                KeyPoolDiagnostics.RecordExhausted(context.CredentialName);
                throw new CredentialRefusalException(
                    StatusCodes.Status429TooManyRequests,
                    "credprox.key_pool_cooled",
                    "Every key in the pool is cooling down.",
                    shortest);
            }

            position = healthy[pool.Counter % healthy.Count];
            pool.Counter = (pool.Counter + 1) % pool.Slots.Count;
        }

        var value = await SecretValues
            .ResolveIfReferenceAsync(options.Secrets[position], secrets, cancellationToken)
            .ConfigureAwait(false);
        if (string.IsNullOrEmpty(value))
        {
            throw new InvalidOperationException(
                $"The key-pool credential '{context.CredentialName}' key at position {position} does not resolve.");
        }

        context.ProviderSelection =
            new KeyPoolSelection(context.CredentialName, position, TimeSpan.FromSeconds(options.CooldownSeconds));
        return value;
    }

    /// <summary>
    /// Cools one position for <paramref name="duration"/>. Called by the response feature
    /// when the vendor answered <c>429</c> for the request that took this position.
    /// </summary>
    internal void Cool(string credentialName, int position, TimeSpan duration)
    {
        if (duration < TimeSpan.Zero)
        {
            duration = TimeSpan.Zero;
        }

        if (!_pools.TryGetValue(credentialName, out var pool))
        {
            return;
        }

        lock (pool.Gate)
        {
            if (position < 0 || position >= pool.Slots.Count)
            {
                return;
            }

            pool.Slots[position].CooldownUntil = _time.GetUtcNow() + duration;
        }

        KeyPoolDiagnostics.RecordCooldown(credentialName, position);
    }

    private sealed class Pool
    {
        internal readonly object Gate = new();
        internal readonly List<Slot> Slots = [];
        internal int Counter;

        internal void Reconcile(IReadOnlyList<string> secrets)
        {
            // A position whose secret reference changed loses its cooldown and its cached
            // value; a position whose reference did not keeps both across a reload.
            while (Slots.Count > secrets.Count)
            {
                Slots.RemoveAt(Slots.Count - 1);
            }

            for (var i = 0; i < secrets.Count; i++)
            {
                if (i < Slots.Count)
                {
                    if (!string.Equals(Slots[i].Reference, secrets[i], StringComparison.Ordinal))
                    {
                        Slots[i] = new Slot(secrets[i]);
                    }
                }
                else
                {
                    Slots.Add(new Slot(secrets[i]));
                }
            }

            if (Counter >= Slots.Count)
            {
                Counter = 0;
            }
        }
    }

    private sealed class Slot(string reference)
    {
        internal string Reference { get; } = reference;
        internal DateTimeOffset? CooldownUntil { get; set; }
    }
}
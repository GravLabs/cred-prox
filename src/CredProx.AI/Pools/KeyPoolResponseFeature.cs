using System.Diagnostics.CodeAnalysis;
using CredProx.Abstractions;
using System.Net.Http.Headers;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace CredProx;

/// <summary>
/// Cools the pool key the vendor answered <c>429</c> for. The provider recorded which
/// position this request took on the request state; on a <c>429</c> the feature reads the
/// response's <c>Retry-After</c> — delta-seconds or HTTP-date — and cools that position
/// for it, or for the pool's configured default when the response carries none or an
/// unusable value. No new span, no body read: the response flows on untouched.
/// </summary>
[Experimental("CREDPROX001")]
public sealed class KeyPoolResponseFeature(KeyPoolProvider provider, TimeProvider time) : IResponseFeature
{
    private readonly KeyPoolProvider _provider = provider ?? throw new ArgumentNullException(nameof(provider));
    private readonly TimeProvider _time = time ?? throw new ArgumentNullException(nameof(time));

    /// <inheritdoc />
    public ValueTask ApplyAsync(HttpContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);

        var state = context.Features.Get<CredProxRequestState>();
        if (state is null
            || state.ProxyResponse is not { } response
            || response.StatusCode != System.Net.HttpStatusCode.TooManyRequests)
        {
            return default;
        }

        if (state.ProviderSelection is not KeyPoolSelection selection)
        {
            return default;
        }

        var duration = ParseRetryAfter(response.Headers.RetryAfter)
            ?? selection.DefaultCooldown;
        _provider.Cool(selection.CredentialName, selection.Position, duration);
        return default;
    }

    private TimeSpan? ParseRetryAfter(RetryConditionHeaderValue? value)
    {
        if (value is null)
        {
            return null;
        }

        if (value.Delta is { } delta)
        {
            return delta;
        }

        if (value.Date is { } date)
        {
            var until = date - _time.GetUtcNow();
            return until > TimeSpan.Zero ? until : TimeSpan.Zero;
        }

        return null;
    }
}
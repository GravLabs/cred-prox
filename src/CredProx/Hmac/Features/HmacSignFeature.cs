using System.Diagnostics.CodeAnalysis;
using CredProx.Abstractions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace CredProx;

/// <summary>
/// The built-in <see cref="Stage.Sign"/> feature for <c>Hmac</c> credentials:
/// builds the configured
/// canonical string from the FINAL outbound request form — the stage runs after header
/// shaping and credential attachment, so a signature over an earlier form can never be
/// produced — computes the HMAC over the resolved key, and writes the signature (and
/// optional timestamp) headers. The body is buffered only when the recipe needs
/// <c>bodyHash</c> and <see cref="HmacOptions.BufferBody"/> is on; a body over
/// <see cref="HmacOptions.MaxBodyBytes"/> answers
/// <c>413 credprox.body_too_large_to_sign</c> and is not forwarded.
/// Buffering goes through <see cref="CredProxRequestState.MeasureOutgoingBodyAsync"/>
/// and replaces the body that flows onward: stages that run after this one must
/// re-read <see cref="CredProxRequestState"/> rather than cache the content they saw
/// earlier.
/// Routes whose credential is not an <c>Hmac</c> — and routes with no credential — pass
/// through untouched.
/// </summary>
[Experimental("CREDPROX001")]
public sealed class HmacSignFeature : IRequestFeature
{
    private readonly CredentialRegistryProvider _registryProvider;
    private readonly TimeProvider _time;
    private readonly ILogger<HmacSignFeature> _logger;

    /// <summary>Creates the feature.</summary>
    /// <param name="registryProvider">The reload-aware credential registry.</param>
    /// <param name="time">The time source for the timestamp component.</param>
    /// <param name="logger">Logs signing failures (messages never contain keys).</param>
    public HmacSignFeature(
        CredentialRegistryProvider registryProvider,
        TimeProvider time,
        ILogger<HmacSignFeature> logger)
    {
        _registryProvider = registryProvider ?? throw new ArgumentNullException(nameof(registryProvider));
        _time = time ?? throw new ArgumentNullException(nameof(time));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <inheritdoc />
    public Stage Stage => Stage.Sign;

    /// <inheritdoc />
    public async ValueTask ApplyAsync(HttpContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (context.Features.Get<CredProxRequestState>() is not { } state || state.IsAborted)
        {
            return;
        }

        if (CredProxMetadata.GetRouteMetadata(context) is not { } metadata
            || !metadata.TryGetValue(CredProxMetadata.Credential, out var name)
            || string.IsNullOrEmpty(name))
        {
            return; // route attaches no credential
        }

        var binding = _registryProvider.Current.Get(name);
        if (binding.TypeName != "Hmac")
        {
            return; // only HMAC credentials sign at this stage
        }

        var options = (HmacOptions)binding.Options;

        if (await TryParseComponentsAsync(state, name, options).ConfigureAwait(false) is not { } components)
        {
            return;
        }

        var (bodyRead, body) = await TryReadBodyAsync(state, name, options, components, cancellationToken).ConfigureAwait(false);
        if (!bodyRead)
        {
            return;
        }

        var (obtained, key) = await TryObtainKeyAsync(state, binding, name, cancellationToken).ConfigureAwait(false);
        if (!obtained)
        {
            return;
        }

        var now = _time.GetUtcNow();
        if (await TryBuildCanonicalAsync(state, options, components, body, now).ConfigureAwait(false) is not { } canonical)
        {
            return;
        }

        PlaceSignature(state, options, HmacSigner.Sign(canonical, key, options), now);
    }

    /// <summary>
    /// Parses the configured canonical-string components. Unreachable for validated configs;
    /// an unparseable one fails closed rather than sign a canonical string the verifier cannot
    /// reproduce, and returns <see langword="null"/>.
    /// </summary>
    private async ValueTask<List<(HmacComponentKind, string)>?> TryParseComponentsAsync(
        CredProxRequestState state, string name, HmacOptions options)
    {
        var components = new List<(HmacComponentKind, string)>(options.Components.Count);
        foreach (var token in options.Components)
        {
            if (!HmacSigner.TryParseComponent(token, out var kind, out var argument))
            {
                await AbortSigningErrorAsync(state, name,
                    $"The HMAC credential '{name}' has an unparseable canonical-string component '{token}'.")
                    .ConfigureAwait(false);
                return null;
            }

            components.Add((kind, argument));
        }

        return components;
    }

    /// <summary>
    /// Reads the body the <c>bodyHash</c> component signs, within the credential's cap. Any
    /// refusal answers its problem and returns <see langword="false"/>; a route that signs no
    /// body hash, or a request without content, signs the empty body.
    /// </summary>
    private async ValueTask<(bool Read, byte[] Body)> TryReadBodyAsync(
        CredProxRequestState state,
        string name,
        HmacOptions options,
        List<(HmacComponentKind Kind, string Argument)> components,
        CancellationToken cancellationToken)
    {
        if (!components.Exists(c => c.Kind == HmacComponentKind.BodyHash)
            || state.ProxyRequest.Content is not { } content)
        {
            return (true, []);
        }

        if (content.Headers.ContentLength > options.MaxBodyBytes)
        {
            await AbortBodyTooLargeAsync(state).ConfigureAwait(false);
            return (false, []);
        }

        if (!options.BufferBody)
        {
            // Validator rejects this combination; defensive fail-closed.
            await AbortSigningErrorAsync(state, name,
                $"The HMAC credential '{name}' needs body buffering for the bodyHash component; enable BufferBody.")
                .ConfigureAwait(false);
            return (false, []);
        }

        // The cap is decided by bytes the core's measured hand-off counted, never by
        // the length the content declares: a null result is exactly a measured
        // overrun, and it is the only failure shape this stage answers with 413. Any
        // other read failure propagates with its own cause, and an overrun installs
        // nothing — the request is refused, not forwarded on a half-read body.
        var measuredBody = await state
            .MeasureOutgoingBodyAsync(options.MaxBodyBytes, cancellationToken)
            .ConfigureAwait(false);
        if (measuredBody is null)
        {
            await AbortBodyTooLargeAsync(state).ConfigureAwait(false);
            return (false, []);
        }

        return (true, measuredBody);
    }

    /// <summary>
    /// Obtains the signing key. A failure answers the credential problem and returns
    /// <see langword="false"/>; the signing provider may be a third party, so the log names
    /// the exception type, never its text.
    /// </summary>
    private async ValueTask<(bool Obtained, string Key)> TryObtainKeyAsync(
        CredProxRequestState state, CredentialBinding binding, string name, CancellationToken cancellationToken)
    {
        try
        {
            var credentialContext = new CredentialRequestContext { CredentialName = name, Partition = state.Partition };
            return (true, await binding.GetCredential(credentialContext, cancellationToken).ConfigureAwait(false));
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            await AbortSigningErrorAsync(state, name,
                $"The HMAC credential '{name}' could not be obtained for this request ({ex.GetType().Name}).")
                .ConfigureAwait(false);
            return (false, string.Empty);
        }
    }

    /// <summary>
    /// Builds the canonical string, or answers 422 and returns <see langword="null"/> when a
    /// component carries the separator: an ambiguous canonical string would sign two distinct
    /// requests the same, so nothing goes upstream. The log line is the exception's message,
    /// which names the component and never the value that carried the separator.
    /// </summary>
    private async ValueTask<string?> TryBuildCanonicalAsync(
        CredProxRequestState state,
        HmacOptions options,
        List<(HmacComponentKind, string)> components,
        byte[] body,
        DateTimeOffset now)
    {
        try
        {
            return HmacSigner.BuildCanonicalString(
                components, state.ProxyRequest, body, options, now, state.OutboundPath, state.OutboundQuery);
        }
        catch (HmacCanonicalAmbiguousException ex)
        {
            _logger.LogWarning("{Message}", ex.Message);
            await state.AbortAsync(
                StatusCodes.Status422UnprocessableEntity,
                ProblemCodes.CanonicalAmbiguous,
                "A signed request component carries the configured HMAC separator; the signature would be ambiguous.").ConfigureAwait(false);
            return null;
        }
    }

    /// <summary>
    /// Replaces, never merges, the signature and timestamp headers: a caller-supplied one is
    /// not carried through (header hygiene, same rule as credential attachment).
    /// </summary>
    private static void PlaceSignature(CredProxRequestState state, HmacOptions options, string signature, DateTimeOffset now)
    {
        // The signature is injected secret material: an echo of it back in a response
        // must be scrubbed like a credential.
        CredProxInjectedSecrets.GetOrCreate(state.HttpContext).Register(signature);
        state.ProxyRequest.Headers.Remove(options.SignatureHeader!);
        state.ProxyRequest.Headers.Add(
            options.SignatureHeader!,
            string.IsNullOrEmpty(options.SchemePrefix) ? signature : options.SchemePrefix + signature);

        if (options.TimestampHeader is { } timestampHeader)
        {
            var timestamp = HmacSigner.FormatTimestamp(now, options.TimestampFormat);
            state.ProxyRequest.Headers.Remove(timestampHeader);
            state.ProxyRequest.Headers.Add(timestampHeader, timestamp);
        }
    }

    private static ValueTask AbortBodyTooLargeAsync(CredProxRequestState state) =>
        state.AbortAsync(
            StatusCodes.Status413PayloadTooLarge,
            ProblemCodes.BodyTooLargeToSign,
            "The request body is too large to sign.");

    private async ValueTask AbortSigningErrorAsync(CredProxRequestState state, string name, string logMessage)
    {
        _logger.LogWarning("{Message}", logMessage);
        await state
            .AbortAsync(StatusCodes.Status502BadGateway, ProblemCodes.CredentialUnavailable,
                "The outbound credential could not be obtained.")
            .ConfigureAwait(false);
    }
}

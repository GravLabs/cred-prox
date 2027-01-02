using System.Diagnostics.CodeAnalysis;
using CredProx.Abstractions;
using Microsoft.AspNetCore.Http;

namespace CredProx;

/// <summary>
/// The per-caller model allow-list: on a route that opts in through the
/// <c>CredProx.AI.Models</c> route metadata — whose value names the form, <c>body</c> (the
/// JSON body's <c>model</c>) or <c>azure-deployment</c> (the deployment segment of the Azure
/// OpenAI path the vendor receives, the body never read) — the model the caller asked for
/// must be on the caller's list under <c>CredProxAI:Models:Callers</c> (exact, case-sensitive
/// names; a trailing <c>*</c> for a prefix), or the request answers
/// <c>403 credprox.model_not_allowed</c> before the credential is attached. The opt-in is
/// checked first, so a route that opts in never forwards unchecked: with no caller identity
/// (an anonymous route, or a host with no callers configured) the request is refused with
/// reason <c>no_caller</c> — there is no unlisted-caller escape for a request that names no
/// caller. It fails closed wherever it cannot be sure: an unlisted caller while
/// <c>CredProxAI:Models:UnlistedCallers</c> refuses (the default), a body over the
/// inspection cap, a body that does not parse, a non-JSON or compressed body, a duplicated
/// <c>model</c> key, and a request that names no model at all. The body is read through
/// <see cref="CredProxRequestState.MeasureOutgoingBodyAsync"/> under the aggregate bound
/// and replayed unchanged, with every content header except the framing ones.
/// </summary>
[Experimental("CREDPROX001")]
public sealed class ModelAllowListFeature(AiModelsOptions options) : IRequestFeature
{
    /// <summary>The route metadata key that opts a route into model enforcement.</summary>
    internal const string ModelsRouteMetadata = "CredProx.AI.Models";

    /// <summary>The opt-in value naming the JSON-body form.</summary>
    internal const string BodyForm = "body";

    /// <summary>The opt-in value naming the Azure deployment path form.</summary>
    internal const string AzureDeploymentForm = "azure-deployment";

    private readonly AiModelsOptions _options = options ?? throw new ArgumentNullException(nameof(options));

    /// <inheritdoc />
    public Stage Stage => Stage.AuthorizeOperation;

    /// <inheritdoc />
    public async ValueTask ApplyAsync(HttpContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (context.Features.Get<CredProxRequestState>() is not { } state)
        {
            return; // not running inside the CredProx transform
        }

        if (CredProxMetadata.GetRouteMetadata(context) is not { } metadata
            || !metadata.TryGetValue(ModelsRouteMetadata, out var optedIn)
            || string.IsNullOrEmpty(optedIn))
        {
            return; // the route does not enforce models
        }

        // The opt-in is checked before anything else: a route that opted in never forwards
        // unchecked, and a request that names no caller cannot be matched against any list.
        if (context.Features.Get<CallerIdentity>() is not { } identity)
        {
            await RefuseAsync(state, "anonymous", "no_caller").ConfigureAwait(false);
            return;
        }

        var measured = await state
            .MeasureOutgoingBodyAsync(_options.MaxInspectionBytes, cancellationToken)
            .ConfigureAwait(false);
        if (measured is null)
        {
            await RefuseAsync(state, identity.CallerId, "oversized_body").ConfigureAwait(false);
            return;
        }

        var headers = state.ProxyRequest.Content?.Headers;
        var azureForm = string.Equals(optedIn, AzureDeploymentForm, StringComparison.Ordinal);
        var model = ModelExtractor.Extract(
            measured,
            headers?.ContentType?.MediaType,
            headers?.ContentEncoding is { Count: > 0 } encodings ? string.Join(",", encodings) : null,
            state.OutboundPath ?? string.Empty,
            azureForm,
            out var reason);

        if (model is null)
        {
            await RefuseAsync(state, identity.CallerId, ModelExtractor.ReasonName(reason)).ConfigureAwait(false);
            return;
        }

        if (!_options.Callers.TryGetValue(identity.CallerId, out var allowed))
        {
            if (_options.UnlistedCallers == UnlistedCallersMode.Refuse)
            {
                await RefuseAsync(state, identity.CallerId, "unlisted_caller").ConfigureAwait(false);
            }

            return;
        }

        if (!allowed.Any(entry =>
                entry.EndsWith("*", StringComparison.Ordinal)
                    ? model.StartsWith(entry[..^1], StringComparison.Ordinal)
                    : string.Equals(entry, model, StringComparison.Ordinal)))
        {
            await RefuseAsync(state, identity.CallerId, "not_listed").ConfigureAwait(false);
        }
    }

    private static ValueTask RefuseAsync(CredProxRequestState state, string callerId, string reason)
    {
        CredProxAiModelsDiagnostics.RecordModelRejection(reason, callerId);
        return state.AbortAsync(
            StatusCodes.Status403Forbidden,
            ModelNotProblemCode.Code,
            "The caller is not allowed this model.");
    }
}
using System.Text.Json;
using System.Text.Json.Nodes;
using CredProx;
using CredProx.Abstractions;
using Yarp.ReverseProxy.Model;

/// <summary>
/// An <see cref="IResponseFeature"/>: renames one top-level field of a JSON response,
/// configured per route as <c>"Shape.RenameField": "from:to"</c>. Bodies over
/// <see cref="MaxBytes"/> fail the response rather than pass through unrenamed.
/// </summary>
public sealed class RenameFieldFeature : IResponseFeature
{
    /// <summary>The route metadata key, valued <c>from:to</c>.</summary>
    public const string MetadataKey = "Shape.RenameField";

    /// <summary>The largest body this feature buffers.</summary>
    public const long MaxBytes = 64 * 1024;

    /// <inheritdoc />
    public Stage Stage => Stage.ShapeResponse;

    /// <inheritdoc />
    public async ValueTask ApplyAsync(HttpContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);

        var metadata = context.Features.Get<IReverseProxyFeature>()?.Route.Config.Metadata;
        if (context.Features.Get<CredProxRequestState>()?.ProxyResponse is not { } response
            || metadata is null
            || !metadata.TryGetValue(MetadataKey, out var rename)
            || rename.Split(':') is not [var from, var to]
            || !response.IsSuccessStatusCode
            || !JsonBodies.IsPlainJson(response.Content))
        {
            return;
        }

        // Reading the body takes ownership of it: from here on this feature must put
        // a complete body back, or fail the response.
        var body = await JsonBodies.ReadCappedAsync(response.Content, MaxBytes, cancellationToken)
            ?? throw new InvalidOperationException("The response body is over the rename feature's size cap.");

        if (JsonNode.Parse(body) is JsonObject root && root.Remove(from, out var value))
        {
            root[to] = value;
            body = JsonSerializer.SerializeToUtf8Bytes(root);
        }

        var original = response.Content;
        response.Content = JsonBodies.Replace(original, body);
        original.Dispose();
    }
}

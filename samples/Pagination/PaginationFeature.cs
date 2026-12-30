using CredProx.Abstractions;
using Microsoft.Extensions.Options;

/// <summary>
/// Follows RFC 8288 <c>rel="next"</c> links for GET requests on routes that opt in, and
/// returns one response with the pages' items merged. One handler per cluster.
/// </summary>
/// <remarks>
/// Order 20 puts this handler outside the built-in throttle (10) and resilience (0)
/// handlers, so every page takes its own throttle permit and gets its own retries.
/// </remarks>
public sealed class PaginationFeature(
    IHttpContextAccessor httpContextAccessor,
    IOptionsMonitor<PaginationOptions> options,
    ILoggerFactory loggerFactory) : IPipelineFeature
{
    /// <inheritdoc />
    public Stage Stage => Stage.Pipeline;

    /// <inheritdoc />
    public int Order => 20;

    /// <inheritdoc />
    public DelegatingHandler CreateHandler(DelegatingHandler innerHandler) =>
        CreateHandler(innerHandler, new PipelineFeatureContext(ClusterId: ""));

    /// <inheritdoc />
    public DelegatingHandler CreateHandler(DelegatingHandler innerHandler, PipelineFeatureContext context) =>
        new PaginationHandler(
            httpContextAccessor,
            options,
            loggerFactory.CreateLogger<PaginationHandler>(),
            context.ClusterId)
        {
            InnerHandler = innerHandler,
        };
}

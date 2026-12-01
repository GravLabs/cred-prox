using System.Diagnostics.CodeAnalysis;
using CredProx;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>
/// The operations package's one chained call (ADR-0007): <c>.AddOperations()</c> replaces
/// the three separate setup calls of 0.14. Each leg switches on from its own
/// <c>CredProx</c> section — writing the config is the setup, the same rule the core's
/// own features follow.
/// </summary>
[Experimental("CREDPROX001")]
public static class CredProxOperationsBuilderExtensions
{
    /// <summary>
    /// Turns on the configured operations legs: throttling from
    /// <c>CredProx:Throttling</c>, resilience from <c>CredProx:Resilience</c>, health
    /// probes from <c>CredProx:Health</c>, and usage metering from
    /// <c>CredProx:Metering</c>. A section that is absent registers nothing for
    /// that leg; a section that is configured without this call refuses startup naming the
    /// package and this method. A section written without settings under it — a single
    /// value, a null, or an empty object — registers nothing either, and startup refuses
    /// it naming the shape: that shape carries intent the leg can never read, so it must
    /// not sit inert.
    /// </summary>
    /// <param name="builder">The CredProx builder from <c>AddCredProx(configuration)</c>.</param>
    /// <returns>The same <paramref name="builder"/>, for chaining.</returns>
    public static CredProxBuilder AddOperations(this CredProxBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);

        var configuration = builder.Configuration;

        if (configuration.GetSection("CredProx:Throttling").GetChildren().Any())
        {
            builder.Services.AddCredProxThrottling(configuration);
        }

        if (configuration.GetSection("CredProx:Resilience").GetChildren().Any())
        {
            builder.Services.AddCredProxResilience(configuration);
        }

        if (configuration.GetSection("CredProx:Health").GetChildren().Any())
        {
            builder.Services.AddCredProxHealthProbes(configuration);
        }

        if (configuration.GetSection("CredProx:Metering").GetChildren().Any())
        {
            builder.Services.AddCredProxMetering(configuration);
        }

        return builder;
    }
}

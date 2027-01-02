using System.Diagnostics.CodeAnalysis;
using CredProx;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>
/// The AI package's one chained call: <c>.AddAi</c>. The package reads its settings from
/// its own top-level <c>CredProxAI</c> section — never under <c>CredProx:</c>, which
/// refuses unknown keys — so writing the config is the setup, the same rule the core's own
/// features follow. The section is read only by this call: a host that never calls
/// <c>AddAi</c> leaves it inert, and a route that opts into a leg the host never turned on
/// is the case the startup gate covers (see the plan §3.8 security note).
/// </summary>
[Experimental("CREDPROX001")]
public static class CredProxAiBuilderExtensions
{
    /// <summary>
    /// Turns on the AI legs: the provider usage readers and the usage-format check, and
    /// the model allow-list under <c>CredProxAI:Models</c>.
    /// </summary>
    /// <param name="builder">The CredProx builder from <c>AddCredProx(configuration)</c>.</param>
    /// <returns>The same <paramref name="builder"/>, for chaining.</returns>
    public static CredProxBuilder AddAi(this CredProxBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);

        // The call is the opt-in: the readers, the format check and the model allow-list
        // register unconditionally here; each leg then waits for its own config or route
        // metadata. A host that never calls AddAi keeps the generic metering leg without
        // token usage and without model enforcement, exactly as before the move.
        builder.Services.AddCredProxAiUsageMetering();
        builder.Services.AddCredProxAiModels(builder.Configuration);
        builder.Services.AddCredProxAiPools();

        return builder;
    }
}
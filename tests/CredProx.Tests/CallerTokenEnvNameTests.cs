using Microsoft.Extensions.Configuration;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// The Azure deploy kit hands the caller's token client ids in through one
/// environment variable whose name follows the double-underscore convention. A
/// stray trailing underscore moves the value off index zero and onto an empty
/// leaf key, and the caller then silently admits nobody. This cell carries the
/// exact name the kit's template sets, so the two cannot drift apart quietly.
/// </summary>
public sealed class CallerTokenEnvNameTests
{
    // Exactly the name samples/DataFactory/infra/main.bicep sets on the host app.
    private const string KitEnvName = "CredProx__Callers__factory-pipeline__TokenClientIds__0";

    [Fact]
    public void TheKitEnvName_BindsIndexZero()
    {
        try
        {
            Environment.SetEnvironmentVariable(KitEnvName, "client-factory");
            var config = new ConfigurationBuilder().AddEnvironmentVariables().Build();
            Assert.Equal(
                "client-factory", config["CredProx:Callers:factory-pipeline:TokenClientIds:0"]);
            var secretSource = new ConfigurationSecretSource(config);
            var registry = new CallerBinder(
                config, new SecretAccessorFactory(secretSource), [new CallerKeyRules()]).Bind();
            Assert.True(registry.TryGet("factory-pipeline", out _));
            Assert.Equal(["client-factory"], registry.GetTokenClientIds("factory-pipeline"));
        }
        finally
        {
            Environment.SetEnvironmentVariable(KitEnvName, null);
        }
    }

    [Fact]
    public void ATrailingUnderscore_BindsNoIndexZero()
    {
        try
        {
            Environment.SetEnvironmentVariable(KitEnvName + "_", "client-factory");
            var config = new ConfigurationBuilder().AddEnvironmentVariables().Build();
            Assert.Null(config["CredProx:Callers:factory-pipeline:TokenClientIds:0"]);
        }
        finally
        {
            Environment.SetEnvironmentVariable(KitEnvName + "_", null);
        }
    }
}

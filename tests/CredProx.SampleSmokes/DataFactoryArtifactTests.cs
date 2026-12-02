using System.Text.Json;
using Xunit;

namespace CredProx.SampleSmokes;

// Offline guards for the importable Data Factory artifacts under the sample's adf/
// folder: every file parses, the gateway linked service presents exactly the
// managed-identity shape aimed at the same audience the host validates, every Copy
// source carries a real pagination rule, and nothing secret-shaped travels inside
// the factory artifacts - no vendor secret lives in the factory is the whole point.
public class DataFactoryArtifactTests
{
    private static readonly string AdfDir = LocateAdfDir();

    [Fact]
    [Trait("Sample", "DataFactory")]
    public void AdfArtifacts_EveryFileParses()
    {
        var files = Directory.GetFiles(AdfDir, "*.json");
        Assert.Equal(7, files.Length);
        foreach (var file in files)
        {
            using var _ = JsonDocument.Parse(File.ReadAllText(file),
                new JsonDocumentOptions { AllowTrailingCommas = false });
        }
    }

    [Fact]
    [Trait("Sample", "DataFactory")]
    public void GatewayLinkedService_IsManagedIdentityForTheHostAudience()
    {
        using var doc = Parse("linkedService.LS_CredProxGateway.json");
        var properties = doc.RootElement.GetProperty("properties");
        Assert.Equal("RestService", properties.GetProperty("type").GetString());
        var typeProperties = properties.GetProperty("typeProperties");
        Assert.Equal("ManagedServiceIdentity",
            typeProperties.GetProperty("authenticationType").GetString());
        // The token the factory asks for must carry aud = the audience the host
        // validates callers against - the one constant both sides have to agree on.
        // In Azure that is the gateway registration's client id (v2 tokens), so the
        // importable linked service and the production config share one placeholder.
        using var hostConfig = JsonDocument.Parse(
            File.ReadAllText(Path.Combine(AdfDir, "..", "appsettings.json")));
        var hostAudience = hostConfig.RootElement.GetProperty("CredProx")
            .GetProperty("CallerToken").GetProperty("Audience").GetString();
        Assert.Equal(hostAudience, typeProperties.GetProperty("aadResourceId").GetString());
        Assert.DoesNotContain("api://", hostAudience);
    }

    [Fact]
    [Trait("Sample", "DataFactory")]
    public void Pipeline_CopySources_CarryRealPaginationRules()
    {
        using var doc = Parse("pipeline.PL_CredProxImport.json");
        var activities = doc.RootElement
            .GetProperty("properties").GetProperty("activities").EnumerateArray().ToList();
        Assert.Equal(2, activities.Count);
        foreach (var activity in activities)
        {
            var source = activity.GetProperty("typeProperties").GetProperty("source");
            Assert.Equal("RestSource", source.GetProperty("type").GetString());
            var rules = source.GetProperty("paginationRules");
            // The page-name rule must match the {page} slot the datasets put in the
            // URL, or pagination silently re-requests page one forever. RANGE's start
            // is the value of the first request as well (measured live: a start of 2
            // never fetched page 1), so the range starts at page 1.
            Assert.Equal("RANGE:1:1000:1",
                rules.GetProperty("QueryParameters.{page}").GetString());
            Assert.Equal("Empty", rules.GetProperty("EndCondition:$.items").GetString());
        }
    }

    [Fact]
    [Trait("Sample", "DataFactory")]
    public void AdfArtifacts_CarryNoSecretShapedValues()
    {
        foreach (var file in Directory.GetFiles(AdfDir, "*.json"))
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(file));
            AssertNoSecrets(doc.RootElement, Path.GetFileName(file));
        }
    }

    private static void AssertNoSecrets(JsonElement element, string file)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (var property in element.EnumerateObject())
                {
                    // "//", "//2", ... are documentation keys, not config.
                    if (System.Text.RegularExpressions.Regex
                            .IsMatch(property.Name, @"^//\d*$"))
                    {
                        continue;
                    }

                    Assert.False(
                        property.Name.Contains("assword", StringComparison.OrdinalIgnoreCase)
                            || property.Name.Contains("Secret", StringComparison.OrdinalIgnoreCase),
                        $"{file}: property name '{property.Name}' is secret-shaped");
                    AssertNoSecrets(property.Value, file);
                }

                break;
            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray())
                {
                    AssertNoSecrets(item, file);
                }

                break;
            case JsonValueKind.String:
                var value = element.GetString() ?? "";
                var head = value.Length > 40 ? value[..40] : value;
                Assert.False(
                    value.Contains("password", StringComparison.OrdinalIgnoreCase)
                        || value.Contains("secret", StringComparison.OrdinalIgnoreCase)
                        || value.Contains("BEGIN ", StringComparison.Ordinal),
                    $"{file}: value '{head}' is secret-shaped");
                break;
        }
    }

    private static JsonDocument Parse(string name) =>
        JsonDocument.Parse(File.ReadAllText(Path.Combine(AdfDir, name)));

    private static string LocateAdfDir()
    {
        var own = AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar);
        var parts = own.Split(Path.DirectorySeparatorChar);
        var binIndex = Array.IndexOf(parts, "bin");
        if (binIndex < 3)
        {
            throw new InvalidOperationException($"unexpected test location '{own}'");
        }

        var repoRoot = string.Join(Path.DirectorySeparatorChar, parts.Take(binIndex - 2));
        return Path.Combine(repoRoot, "samples", "DataFactory", "adf");
    }
}

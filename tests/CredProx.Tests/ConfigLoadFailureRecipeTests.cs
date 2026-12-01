using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Primitives;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// Witness for the README "Seeing a bad config save (host recipe)" (4b unit 3): a malformed
/// save logs exactly one line naming the file and the error type and leaves the running
/// registry untouched — the exception propagates and the change token never fires — while the
/// next good save rebinds normally. The negative cell proves why the recipe forbids
/// <c>context.Ignore = true</c>: the provider has already cleared the file's data, so letting
/// the reload through rebinds a gutted snapshot.
/// </summary>
public sealed class ConfigLoadFailureRecipeTests : IDisposable
{
    private readonly string _dir = Path.Combine(
        Path.GetTempPath(), "credprox-cfgload-" + Guid.NewGuid().ToString("N"));

    public ConfigLoadFailureRecipeTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try
        {
            Directory.Delete(_dir, recursive: true);
        }
        catch (IOException)
        {
            // best effort on a temp dir
        }
    }

    private string ConfigPath => Path.Combine(_dir, "appsettings.json");

    private static string GoodJson(params string[] credentialNames) =>
        "{\"CredProx\":{\"Credentials\":{" +
        string.Join(",", credentialNames.Select(n =>
            $"\"{n}\":{{\"Type\":\"StaticKey\",\"Secret\":\"secret:{n}\",\"Name\":\"X-{n}\"}}")) +
        "},\"Secrets\":{" +
        string.Join(",", credentialNames.Select(n => $"\"secret:{n}\":\"v-{n}\"")) + "}}}";

    /// <summary>
    /// Writes atomically (temp file + rename) so the file watcher sees exactly one change
    /// event carrying exactly the final content — no half-written reads.
    /// </summary>
    private void WriteConfigAtomically(string content)
    {
        var temp = ConfigPath + ".pending";
        File.WriteAllText(temp, content);
        File.Move(temp, ConfigPath, overwrite: true);
    }

    // The README recipe verbatim, with a variant switch ONLY for the negative control.
    private static void ObserveConfigLoadFailures(
        IConfigurationBuilder builder,
        ILogger logger,
        bool ignoreSoThatReloadProceeds = false)
    {
        foreach (var source in builder.Sources.OfType<FileConfigurationSource>())
        {
            var path = source.Path;
            source.OnLoadException = context =>
            {
                logger.LogWarning(
                    "Config file '{File}' failed to reload with {Error}; keeping the running configuration.",
                    path,
                    context.Exception.GetType().Name);
                if (ignoreSoThatReloadProceeds)
                {
                    context.Ignore = true; // forbidden by the recipe; the negative control does this
                }
            };
        }
    }

    /// <summary>The registry pattern in miniature: bind once, rebind only on the token.</summary>
    private sealed class RegistrySnapshot : IDisposable
    {
        private readonly IConfiguration _config;
        private readonly IDisposable _registration;

        public RegistrySnapshot(IConfiguration config)
        {
            _config = config;
            Rebind();
            _registration = ChangeToken.OnChange(config.GetReloadToken, Rebind);
        }

        public List<string> Names { get; private set; } = [];
        public int Rebinds { get; private set; }

        private void Rebind()
        {
            Names = _config.GetSection("CredProx:Credentials").GetChildren()
                .Select(child => child.Key).ToList();
            Rebinds++;
        }

        public void Dispose() => _registration.Dispose();
    }

    private static async Task WaitUntil(Func<bool> condition, string because)
    {
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(15);
        while (DateTime.UtcNow < deadline)
        {
            if (condition())
            {
                return;
            }

            await Task.Delay(50);
        }

        throw new TimeoutException($"Timed out waiting for: {because}");
    }

    private const string TruncatedJson = "{\"CredProx\":{\"Credentials\":{\"contoso\"";

    [Fact]
    public async Task MalformedSave_LogsOneLine_KeepsRegistry_ThenGoodSaveRebinds()
    {
        WriteConfigAtomically(GoodJson("contoso"));
        var factory = new CapturingLoggerFactory();
        var builder = new ConfigurationBuilder()
            .AddJsonFile(ConfigPath, optional: false, reloadOnChange: true);
        ObserveConfigLoadFailures(builder, factory.CreateLogger("recipe"));
        using var config = (ConfigurationRoot)builder.Build();
        using var registry = new RegistrySnapshot(config);

        Assert.Equal(new[] { "contoso" }, registry.Names);
        Assert.Equal(1, registry.Rebinds);

        // Truncated save: one line, and the running registry is untouched.
        WriteConfigAtomically(TruncatedJson);
        await WaitUntil(
            () => factory.Entries.Any(e => e.Message.Contains("failed to reload", StringComparison.Ordinal)),
            "the reload-failure line");

        var failures = factory.Entries
            .Where(e => e.Message.Contains("failed to reload", StringComparison.Ordinal))
            .ToList();
        Assert.Single(failures);
        Assert.Equal(LogLevel.Warning, failures[0].Level);
        // The line names the file — source.Path as .NET normalizes an absolute AddJsonFile,
        // i.e. the file name (the base path is the app's, so the name is the operator's cue).
        Assert.Contains("appsettings.json", failures[0].Message, StringComparison.Ordinal);
        // The provider rethrows parse failures wrapped as InvalidDataException — the type
        // the line names, exactly as the host would see it.
        Assert.Contains("InvalidDataException", failures[0].Message, StringComparison.Ordinal);
        Assert.Equal(new[] { "contoso" }, registry.Names);
        Assert.Equal(1, registry.Rebinds); // the token did not fire: the exception kept it silent

        // The next good save rebinds normally.
        WriteConfigAtomically(GoodJson("contoso", "fabrikam"));
        await WaitUntil(() => registry.Rebinds >= 2, "the good save to rebind the registry");
        Assert.Contains("fabrikam", registry.Names);
    }

    [Fact]
    public async Task IgnoreTrue_NegativeControl_RebindsGutted_ProvesTheRecipesBan()
    {
        WriteConfigAtomically(GoodJson("contoso"));
        var factory = new CapturingLoggerFactory();
        var builder = new ConfigurationBuilder()
            .AddJsonFile(ConfigPath, optional: false, reloadOnChange: true);
        ObserveConfigLoadFailures(builder, factory.CreateLogger("recipe"), ignoreSoThatReloadProceeds: true);
        using var config = (ConfigurationRoot)builder.Build();
        using var registry = new RegistrySnapshot(config);
        Assert.Equal(new[] { "contoso" }, registry.Names);

        WriteConfigAtomically(TruncatedJson);
        await WaitUntil(() => registry.Rebinds >= 2, "a rebind against the cleared file");

        // With Ignore=true the reload proceeded over data the provider had ALREADY cleared:
        // the snapshot lost contoso. That gutted rebind is exactly what the recipe forbids.
        Assert.DoesNotContain("contoso", registry.Names);
    }
}

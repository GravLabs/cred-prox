using Xunit;

namespace CredProx.LiveTests;

// The openai vendor's machine-local contract, proven offline against planted files
// in the temp directory (same shape as the AiGateway contract cells): a missing file
// names OPENAI_API_KEY, a loose mode names the actual octal, a well-formed 600 file
// round-trips, and a wrong-shape value is a problem that names the variable and the
// expectation but never the value. These cells use the path override and never touch
// the real ~/.config/credprox-live.
[Trait("Layer", "Offline")]
[Trait("Vendor", "openai")]
public sealed class OpenAIEnvContractTests : IDisposable
{
    private readonly string _tempPath = Path.Combine(
        Path.GetTempPath(),
        $"credprox-live-openai-{Guid.NewGuid():N}.env");

    public void Dispose()
    {
        try
        {
            File.Delete(_tempPath);
        }
        catch (IOException)
        {
            // scratch file; the temp dir clears it
        }
    }

    [Fact]
    public void FileGate_NamesTheVariable_ModeAndRoundTrip()
    {
        var absent = LiveEnv.Probe(OpenAIEnv.Vendor, OpenAIEnv.RequiredKeys, _tempPath + ".absent");
        Assert.False(absent.Available);
        Assert.Contains("does not exist", absent.SkipReason, StringComparison.Ordinal);
        Assert.Contains(
            "~/.config/credprox-live/live.env", absent.SkipReason, StringComparison.Ordinal);
        Assert.Contains("OPENAI_API_KEY", absent.SkipReason, StringComparison.Ordinal);

        File.WriteAllLines(_tempPath, new[] { "OPENAI_API_KEY=" + OpenAIFixture.StubApiKey });
        File.SetUnixFileMode(
            _tempPath,
            UnixFileMode.UserRead | UnixFileMode.UserWrite |
            UnixFileMode.GroupRead | UnixFileMode.OtherRead); // 644
        var loose = LiveEnv.Probe(OpenAIEnv.Vendor, OpenAIEnv.RequiredKeys, _tempPath);
        Assert.False(loose.Available);
        Assert.Contains(
            "mode 644, must be exactly 600", string.Join("; ", loose.Problems),
            StringComparison.Ordinal);

        var missing = Path.Combine(
            Path.GetTempPath(), $"credprox-live-openai-missing-{Guid.NewGuid():N}.env");
        File.WriteAllLines(missing, new[] { "# no keys here" });
        File.SetUnixFileMode(missing, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        var noKey = LiveEnv.Probe(OpenAIEnv.Vendor, OpenAIEnv.RequiredKeys, missing);
        Assert.False(noKey.Available);
        Assert.Contains(
            "missing variables: OPENAI_API_KEY", string.Join("; ", noKey.Problems),
            StringComparison.Ordinal);
        File.Delete(missing);

        File.SetUnixFileMode(_tempPath, UnixFileMode.UserRead | UnixFileMode.UserWrite); // 600
        var probe = LiveEnv.Probe(OpenAIEnv.Vendor, OpenAIEnv.RequiredKeys, _tempPath);
        Assert.True(probe.Available, string.Join("; ", probe.Problems));
        Assert.Equal(OpenAIFixture.StubApiKey, probe.Values["OPENAI_API_KEY"]);
    }

    [Fact]
    public void ValueProblems_NameBadShapesWithoutEchoingValues()
    {
        var shortKey = OpenAIEnv.ValueProblems(new Dictionary<string, string>
        {
            ["OPENAI_API_KEY"] = "sk-tiny",
        });
        Assert.Single(shortKey);
        Assert.Contains("OPENAI_API_KEY", shortKey[0], StringComparison.Ordinal);
        Assert.DoesNotContain("sk-tiny", shortKey[0], StringComparison.Ordinal);

        var wrongPrefix = OpenAIEnv.ValueProblems(new Dictionary<string, string>
        {
            ["OPENAI_API_KEY"] = "pk-something-else-entirely-0123456789",
        });
        Assert.Single(wrongPrefix);
        Assert.DoesNotContain("pk-something", wrongPrefix[0], StringComparison.Ordinal);

        var good = OpenAIEnv.ValueProblems(new Dictionary<string, string>
        {
            ["OPENAI_API_KEY"] = OpenAIFixture.StubApiKey,
        });
        Assert.Empty(good);
    }
}

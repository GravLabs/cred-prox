using System.Security.Cryptography;
using System.Text;
using Xunit;

namespace CredProx.LiveTests;

// The google vendor's machine-local contract, proven offline against planted files
// in the temp directory (same shape as the AiGateway contract cells): a missing file
// names the three variables, a loose mode names the actual octal, a well-formed 600
// file round-trips, and wrong-shape values are problems that name the variable and
// the expectation but never the value. These cells use the path override and never
// touch the real ~/.config/credprox-live.
[Trait("Layer", "Offline")]
[Trait("Vendor", "google")]
public sealed class GoogleEnvContractTests : IDisposable
{
    private static readonly string FixturePem = RSA.Create(2048).ExportPkcs8PrivateKeyPem();
    private static readonly string FixturePemBase64 =
        Convert.ToBase64String(Encoding.UTF8.GetBytes(FixturePem));

    private readonly string _tempPath = Path.Combine(
        Path.GetTempPath(),
        $"credprox-live-google-{Guid.NewGuid():N}.env");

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
    public void FileGate_NamesTheVariables_ModeAndRoundTrip()
    {
        var absent = LiveEnv.Probe(GoogleEnv.Vendor, GoogleEnv.RequiredKeys, _tempPath + ".absent");
        Assert.False(absent.Available);
        Assert.Contains("does not exist", absent.SkipReason, StringComparison.Ordinal);
        Assert.Contains(
            "~/.config/credprox-live/live.env", absent.SkipReason, StringComparison.Ordinal);
        Assert.Contains("GOOGLE_SA_EMAIL", absent.SkipReason, StringComparison.Ordinal);
        Assert.Contains(
            "GOOGLE_SA_PRIVATE_KEY_BASE64", absent.SkipReason, StringComparison.Ordinal);
        Assert.Contains("GOOGLE_PROJECT_ID", absent.SkipReason, StringComparison.Ordinal);

        WriteFile("644");
        var loose = LiveEnv.Probe(GoogleEnv.Vendor, GoogleEnv.RequiredKeys, _tempPath);
        Assert.False(loose.Available);
        Assert.Contains(
            "mode 644, must be exactly 600", string.Join("; ", loose.Problems),
            StringComparison.Ordinal);

        var missing = Path.Combine(
            Path.GetTempPath(), $"credprox-live-google-missing-{Guid.NewGuid():N}.env");
        File.WriteAllLines(missing, new[] { "# no keys here" });
        File.SetUnixFileMode(missing, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        var noKey = LiveEnv.Probe(GoogleEnv.Vendor, GoogleEnv.RequiredKeys, missing);
        Assert.False(noKey.Available);
        Assert.Contains(
            "missing variables: GOOGLE_SA_EMAIL, GOOGLE_SA_PRIVATE_KEY_BASE64, GOOGLE_PROJECT_ID",
            string.Join("; ", noKey.Problems),
            StringComparison.Ordinal);
        File.Delete(missing);

        WriteFile("600");
        var probe = LiveEnv.Probe(GoogleEnv.Vendor, GoogleEnv.RequiredKeys, _tempPath);
        Assert.True(probe.Available, string.Join("; ", probe.Problems));
        Assert.Equal(
            "harness@credprox-test.iam.gserviceaccount.com",
            probe.Values["GOOGLE_SA_EMAIL"]);
        Assert.Equal(FixturePemBase64, probe.Values["GOOGLE_SA_PRIVATE_KEY_BASE64"]);
        Assert.Equal("credprox-test", probe.Values["GOOGLE_PROJECT_ID"]);
    }

    [Fact]
    public void ValueProblems_NameBadShapesWithoutEchoingValues()
    {
        var problems = GoogleEnv.ValueProblems(new Dictionary<string, string>
        {
            ["GOOGLE_SA_EMAIL"] = "user@example.com",
            ["GOOGLE_SA_PRIVATE_KEY_BASE64"] = "not-base64!!",
            ["GOOGLE_PROJECT_ID"] = "Bad_Project",
        });
        Assert.Equal(3, problems.Count);
        Assert.Contains("GOOGLE_SA_EMAIL", problems[0], StringComparison.Ordinal);
        Assert.DoesNotContain("user@example.com", problems[0], StringComparison.Ordinal);
        Assert.Contains("GOOGLE_SA_PRIVATE_KEY_BASE64", problems[1], StringComparison.Ordinal);
        Assert.DoesNotContain("not-base64", problems[1], StringComparison.Ordinal);
        Assert.Contains("GOOGLE_PROJECT_ID", problems[2], StringComparison.Ordinal);

        var good = GoogleEnv.ValueProblems(new Dictionary<string, string>
        {
            ["GOOGLE_SA_EMAIL"] = "harness@credprox-test.iam.gserviceaccount.com",
            ["GOOGLE_SA_PRIVATE_KEY_BASE64"] = FixturePemBase64,
            ["GOOGLE_PROJECT_ID"] = "credprox-test",
        });
        Assert.Empty(good);
    }

    private void WriteFile(string mode)
    {
        File.WriteAllLines(_tempPath, new[]
        {
            "GOOGLE_SA_EMAIL=harness@credprox-test.iam.gserviceaccount.com",
            "GOOGLE_SA_PRIVATE_KEY_BASE64=" + FixturePemBase64,
            "GOOGLE_PROJECT_ID=credprox-test",
        });
        UnixFileMode fileMode = mode == "644"
            ? UnixFileMode.UserRead | UnixFileMode.UserWrite
                | UnixFileMode.GroupRead | UnixFileMode.OtherRead
            : UnixFileMode.UserRead | UnixFileMode.UserWrite;
        File.SetUnixFileMode(_tempPath, fileMode);
    }
}

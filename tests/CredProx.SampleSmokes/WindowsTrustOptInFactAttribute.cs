using Xunit;
namespace CredProx.SampleSmokes;
/// <summary>
/// A fact that needs the stand-in's certificate trusted by the sample host on
/// Windows. Windows trusts only its certificate store, so the fixture installs
/// the minted cert there - on CI (elevated, no prompt) or on a developer machine
/// that opted in with CREDPROX_TEST_TRUST_STANDIN=1, because adding a root cert
/// can show a modal security confirmation and a test must never change the
/// developer's trust store silently. Elsewhere the cell is reported as skipped
/// with the reason, never silently passed. Linux and macOS need no trust: the
/// host reads SSL_CERT_FILE.
/// </summary>
public sealed class WindowsTrustOptInFactAttribute : FactAttribute
{
    public WindowsTrustOptInFactAttribute()
    {
        if (OperatingSystem.IsWindows()
            && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true"
            && Environment.GetEnvironmentVariable("CREDPROX_TEST_TRUST_STANDIN") != "1")
        {
            Skip = "Windows trusts only its certificate store; set CREDPROX_TEST_TRUST_STANDIN=1 "
                + "to let the test add and remove the stand-in certificate";
        }
    }
}
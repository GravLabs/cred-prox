using Xunit;

namespace CredProx.Tests;

/// <summary>
/// A fact that runs only on Linux and macOS. It is for tests of the repository's bash
/// scripts and Unix file modes, which have no Windows equivalent; on Windows the test is
/// reported as skipped with the reason, never silently passed.
/// </summary>
public sealed class UnixOnlyFactAttribute : FactAttribute
{
    public UnixOnlyFactAttribute()
    {
        if (OperatingSystem.IsWindows())
        {
            Skip = "Unix only: runs a bash script and checks Unix file modes";
        }
    }
}

using Xunit;

namespace CredProx.Tests;

/// <summary>
/// A fact that runs only on Windows. It is for tests of Windows-only behaviour — the
/// SChannel client-certificate path, key-store persistence — which Linux and macOS do
/// not exercise; elsewhere the test is reported as skipped with the reason, never
/// silently passed.
/// </summary>
public sealed class WindowsOnlyFactAttribute : FactAttribute
{
    public WindowsOnlyFactAttribute()
    {
        if (!OperatingSystem.IsWindows())
        {
            Skip = "Windows only: exercises the SChannel client-certificate path";
        }
    }
}
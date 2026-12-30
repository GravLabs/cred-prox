using Xunit;

namespace CredProx.Tests;

/// <summary>
/// Every sample ships two smoke entry points: <c>smoke.sh</c> for Linux and macOS and
/// <c>smoke.ps1</c> for Windows. Both must exist and run the same <c>dotnet test</c> line, so
/// a filter changed in one script cannot leave the other testing something else.
/// </summary>
public sealed class SampleSmokeScriptParityTests
{
    [Fact]
    public void EverySample_HasAPowerShellSmokeRunningTheSameLine()
    {
        var problems = new List<string>();
        foreach (var dir in Directory.EnumerateDirectories(Path.Combine(RepoRoot(), "samples"))
                     .Where(d => Directory.GetFiles(d, "*.csproj").Length > 0)
                     .OrderBy(d => d, StringComparer.Ordinal))
        {
            var name = Path.GetFileName(dir);
            var sh = Path.Combine(dir, "smoke.sh");
            var ps1 = Path.Combine(dir, "smoke.ps1");
            if (!File.Exists(sh) || !File.Exists(ps1))
            {
                problems.Add($"{name}: needs both smoke.sh and smoke.ps1");
                continue;
            }

            var shLine = TestLine(sh);
            var ps1Line = TestLine(ps1);
            if (shLine is null || shLine != ps1Line)
            {
                problems.Add($"{name}: smoke.sh runs [{shLine}] but smoke.ps1 runs [{ps1Line}]");
            }
        }

        Assert.True(problems.Count == 0, string.Join("; ", problems));
    }

    // The one content line that starts with 'dotnet test'; null when there is not exactly one.
    private static string? TestLine(string path)
    {
        var lines = File.ReadAllLines(path)
            .Select(l => l.Trim())
            .Where(l => l.StartsWith("dotnet test", StringComparison.Ordinal))
            .ToArray();
        return lines.Length == 1 ? lines[0] : null;
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "CredProx.slnx")))
        {
            dir = dir.Parent;
        }

        Assert.NotNull(dir);
        return dir!.FullName;
    }
}

using System.Diagnostics;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// Slice-7 item 0 (the slice-5 follow-up gate's F-A): the typed-value guard in
/// live-credentials.sh protects the prompt, but a value that was already stored
/// garbled sits in the file forever and nothing says so. <c>status</c> must flag
/// it by name — never by value — so a garbled file is visible without ever
/// printing the file. This cell runs the committed script against a throwaway
/// HOME holding one laced stored value and one clean one.
/// </summary>
public sealed class LiveCredentialsStoredGuardTests
{
    [Fact]
    public void Status_NamesAControlCharLacedStoredValue_AndNeverItsValue()
    {
        var root = RepoRoot();
        var script = Path.Combine(root, "scripts", "live-credentials.sh");
        Assert.True(File.Exists(script), $"script missing: {script}");

        var home = Directory.CreateTempSubdirectory("credprox-s7-item0-").FullName;
        try
        {
            var dir = Path.Combine(home, ".config", "credprox-live");
            Directory.CreateDirectory(dir);
            const string laced = "sk-laced-\u001b[31mvalue";
            const string clean = "clean-secret-value";
            File.WriteAllLines(Path.Combine(dir, "live.env"), new[]
            {
                "# seeded by LiveCredentialsStoredGuardTests",
                $"OPENAI_API_KEY={laced}",
                $"ANTHROPIC_API_KEY={clean}",
            });
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(
                    Path.Combine(dir, "live.env"),
                    UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }

            var psi = new ProcessStartInfo("/bin/bash")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                WorkingDirectory = root,
            };
            psi.Environment["HOME"] = home;
            psi.ArgumentList.Add(script);
            psi.ArgumentList.Add("status");
            using var process = Process.Start(psi);
            Assert.NotNull(process);
            var stdout = process.StandardOutput.ReadToEnd();
            var stderr = process.StandardError.ReadToEnd();
            process.WaitForExit();
            Assert.True(process.ExitCode == 0, $"status exited {process.ExitCode}: {stderr}");

            var lacedLine = StatusLine(stdout, "OPENAI_API_KEY");
            var cleanLine = StatusLine(stdout, "ANTHROPIC_API_KEY");
            Assert.Contains("control characters", lacedLine);
            Assert.DoesNotContain("control characters", cleanLine);
            Assert.Contains("set", cleanLine);

            // The whole point: names and verdicts only. No value, no escape bytes.
            Assert.DoesNotContain("sk-laced-", stdout);
            Assert.DoesNotContain("clean-secret-value", stdout);
            Assert.DoesNotContain("sk-laced-", stderr);
            Assert.DoesNotContain("clean-secret-value", stderr);
            Assert.DoesNotContain((char)27, stdout + stderr);
            Assert.Contains("mode 600", stdout);
        }
        finally
        {
            Directory.Delete(home, recursive: true);
        }
    }

    private static string StatusLine(string stdout, string name)
    {
        var line = stdout.Split('\n').SingleOrDefault(l => l.Contains(name));
        Assert.NotNull(line);
        return line!;
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "docs", "credprox-plan.md")))
        {
            dir = dir.Parent;
        }

        Assert.NotNull(dir);
        return dir!.FullName;
    }
}

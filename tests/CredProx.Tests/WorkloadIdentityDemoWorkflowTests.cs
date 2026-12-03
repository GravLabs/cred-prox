using System.Text.RegularExpressions;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// The workload-identity live-demo workflow must stay what its promise says it is:
/// human-triggered only (workflow_dispatch, no push/pull_request/schedule), least-
/// privilege permissions with exactly id-token: write where the platform token is
/// needed, the environment that forms the federation subject, and every third-party
/// action pinned to a full commit SHA (GitHub-owned actions exempt, matching the
/// blessed semantics of scripts/check-publish-workflow.py). Every pin reads content
/// lines only — a trigger or permission recited in a comment satisfies nothing.
/// </summary>
public sealed class WorkloadIdentityDemoWorkflowTests
{
    private static readonly Regex UsesPattern = new(
        @"uses:\s*(?<repo>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@(?<ref>[^\s]+)", RegexOptions.Compiled);

    [Fact]
    public void Trigger_IsWorkflowDispatchOnly()
    {
        var lines = ContentLines();
        var onIndex = Array.FindIndex(lines, l => l.Trim() == "on:");
        Assert.True(onIndex >= 0, "the workflow has no top-level 'on:' line");
        var triggers = new List<string>();
        foreach (var line in lines.Skip(onIndex + 1))
        {
            if (line.Length == 0 || !char.IsWhiteSpace(line[0]))
            {
                break; // next top-level key
            }

            triggers.Add(line.Trim().TrimEnd(':'));
        }

        Assert.Equal(["workflow_dispatch"], triggers);
        // Belt against a trigger added outside the on: block's indentation shape:
        // none of the automated trigger names may appear as content anywhere.
        foreach (var forbidden in new[] { "push:", "pull_request:", "schedule:", "workflow_call:" })
        {
            Assert.DoesNotContain(lines, l => l.Trim() == forbidden || l.Trim().StartsWith(forbidden + " "));
        }
    }

    [Fact]
    public void Permissions_TopLevelDenyAll_WithIdTokenWriteOnTheJob()
    {
        // YAML ignores what follows an unquoted # — compare the VALUE, so an inline
        // annotation cannot break a real declaration. A permission recited only in a
        // comment still satisfies nothing: after stripping, that line is empty.
        var values = ContentLines().Select(l => l.Split('#')[0].Trim()).ToList();
        Assert.Contains(values, v => v == "permissions: {}");
        Assert.Contains(values, v => v == "id-token: write");
        Assert.Contains(values, v => v == "contents: read");
    }

    [Fact]
    public void Job_RunsUnderTheFederationEnvironment()
    {
        // The subject form the setup script mints is repo:<repo>:environment:<name>;
        // the workflow must actually run under that environment or the runner never
        // stamps the matching subject.
        Assert.Contains(ContentLines(), l => l.Trim() == "environment: workload-identity-demo");
    }

    [Fact]
    public void ThirdPartyActions_ArePinnedToFullShas()
    {
        foreach (var line in ContentLines())
        {
            var match = UsesPattern.Match(line);
            if (!match.Success)
            {
                continue;
            }

            var owner = match.Groups["repo"].Value.Split('/')[0];
            if (owner == "actions")
            {
                continue; // GitHub-owned, exempt like check-publish-workflow.py
            }

            Assert.Matches("^[0-9a-f]{40}$", match.Groups["ref"].Value);
        }
    }

    [Fact]
    public void Host_ActuallyRunsWithTheDocumentedPlatformSwitch()
    {
        // The demo is only a demo if the host runs with the platform the sample
        // documents — a step name that says so does not run anything.
        Assert.Contains(ContentLines(), l => l.Contains("WIF__PLATFORM=github-actions", StringComparison.Ordinal));
        Assert.Contains(ContentLines(), l => l.Contains("grep -q \"EnumerationResults\"", StringComparison.Ordinal));
    }

    [Fact]
    public void SetupScriptSubject_NamesTheSameEnvironmentAsTheWorkflow()
    {
        // The script's header promises the federated subject and the workflow name
        // the same environment. Without this pin the two drift apart and the runner
        // stamps a subject no federated credential trusts — every other cell stays
        // green while the live demo can never authenticate.
        var script = File.ReadAllLines(Path.Combine(RepoRoot(), "scripts", "live-workload-identity.sh"));
        var subjectLine = Assert.Single(script, l => l.StartsWith("SUBJECT=\"repo:", StringComparison.Ordinal));
        var environmentInSubject = subjectLine.Split(":environment:")[1].Trim('"');
        Assert.Equal("workload-identity-demo", environmentInSubject);
        Assert.Contains(ContentLines(), l => l.Trim() == "environment: " + environmentInSubject);
    }

    // A commented line can never configure a runner: every pin reads content lines
    // only, the same filter SamplesCiWiringTests applies.
    private static string[] ContentLines()
    {
        var path = Path.Combine(RepoRoot(), ".github", "workflows", "workload-identity-demo.yml");
        return File.ReadAllLines(path)
            .Where(l => !l.TrimStart().StartsWith("#", StringComparison.Ordinal))
            .ToArray();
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

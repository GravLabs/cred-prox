using System.Text.RegularExpressions;
using Xunit;

namespace CredProx.LiveTests;

// The structural arm for the runner's leak scan: the central env file's filling
// script declares every secret variable by name and kind, and the runner's scan
// must carry a value arm for every non-plain kind (plain rows are ids and names,
// not secrets). Without this cell, adding a secret row and forgetting its arm
// leaves the runner's own claim — every loaded secret present is scanned — false
// with nothing RED anywhere; the value canaries only prove the arms they plant.
// The arms are checked inside the runner's leak_scan function body, not merely
// somewhere in its text: a secret name exported for a vendor elsewhere does not
// scan anything. It resolves the runner through LocateRunner() to read its text
// but never starts it; the marker is still required — every class that resolves
// the runner derives it, so the filter-token name scan sees this class's name
// and its methods'.
[Trait("Layer", "Offline")]
public sealed class LiveSecretArmsTests : ExecutesLiveRunner
{
    [Fact]
    public void EveryNonPlainSecretVariable_HasAValueArmInTheRunner()
    {
        var runnerPath = SecretPropagationStubs.LocateRunner();
        var runner = File.ReadAllText(runnerPath);
        var filling = File.ReadAllText(
            Path.Combine(Path.GetDirectoryName(runnerPath)!, "live-credentials.sh"));

        var rows = new List<(string Name, string Kind)>();
        foreach (Match m in Regex.Matches(filling, @"""([A-Z0-9_]+)\|[^|""]+\|([a-z]+)"""))
        {
            rows.Add((m.Groups[1].Value, m.Groups[2].Value));
        }

        Assert.True(
            rows.Count == 10,
            $"the filling script yielded {rows.Count} name rows, not the ten "
            + "measured 2026-12-01 (the tenth is the plain OPENAI_CHAT_MODEL "
            + "override row) — re-measure and update deliberately, "
            + "a floor would let a vanished row pass");

        // The arms must live inside the scan: slice the runner text to the
        // leak_scan body (its definition line to the first column-zero close)
        // before matching, and refuse to pass a misplaced slice:
        var scanStart = runner.IndexOf("leak_scan() {", StringComparison.Ordinal);
        Assert.True(scanStart >= 0, "the runner defines no leak_scan function");
        var scanEnd = runner.IndexOf("\n}", scanStart, StringComparison.Ordinal);
        Assert.True(scanEnd > scanStart, "leak_scan never closes at column zero");
        var scan = runner[scanStart..scanEnd];
        Assert.True(
            scan.Contains("leak_scanned=1", StringComparison.Ordinal)
                && scan.Contains("flat_log", StringComparison.Ordinal),
            "the leak_scan slice is empty or misplaced");

        // The needle matches only the dollar-brace read a real arm uses
        // (${loaded[NAME]...}): a bare mention of loaded[NAME] inside the scan
        // — a comment, say — must not satisfy the guard for a row that is
        // never actually scanned.
        var unarm = rows
            .Where(r => r.Kind != "plain"
                && !scan.Contains($"${{loaded[{r.Name}]", StringComparison.Ordinal))
            .Select(r => $"{r.Name} ({r.Kind})")
            .ToList();
        Assert.True(
            unarm.Count == 0,
            $"secret variables with no leak-scan arm in {Path.GetFileName(runnerPath)}: "
            + string.Join(", ", unarm));

        // the known secret set must be present in the parse, so a renamed row
        // cannot satisfy the guard by vanishing from it:
        foreach (var name in new[]
                 {
                     "PRIVATE_KEY_BASE64", "ANTHROPIC_API_KEY",
                     "GOOGLE_SA_PRIVATE_KEY_BASE64", "OPENAI_API_KEY", "TENANT_ID",
                 })
        {
            Assert.Contains(rows, r => r.Name == name && r.Kind != "plain");
        }
    }
}

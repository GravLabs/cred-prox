using System.Text;
using System.Text.RegularExpressions;
using Xunit;
namespace CredProx.SampleSmokes;
// Build proof for the smoke project itself — the class that failed 0.15.2 CI.
// CI's unfiltered `dotnet test tests/CredProx.SampleSmokes` on a clean checkout
// builds ONLY this project and what it references; at 78235cd the smoke project
// referenced 36 sample projects and the AgentTokens fixtures execed
// samples/AgentTokens/Agent/Agent.dll, which no reference built, so every
// AgentTokens cell died in its fixture ctor. Local and review batteries passed
// because a full-solution build had left the dll on disk — which is exactly why
// this guard does NOT check dlls on disk (vacuous in a full-solution tree, and
// a full-solution tree is what hid the miss; the review's self-audit). The
// reference half is what CI needs, so the reference half is the gate.
// Mirrors tests/CredProx.LiveTests/LiveFixtureBuildProofTests.cs (roster-free
// variant) for its sibling consumer; that file's own comment records how a
// hand-kept roster went stale, so this one has NO hand roster at all:
// RULE (builder ruling for this guard, agreed with the checker 2026-11-25): every
// samples/**/*.csproj must be a ProjectReference of this csproj. At fc4c529 the
// set of sample projects equals the set this project launches (37 = 37,
// the review's comm -23 empty in both directions), so the superset rule is
// honest today, and it is the only rule that cannot be outrun in either drift
// direction: a NEW sample directory turns this cell RED before any fixture
// ever launches it (the exact 0.15.2 sequence — sample added, reference
// forgotten), and a fixture starting to launch any existing sample is already
// covered because all samples are referenced. A sample that genuinely wants to
// stay unreferenced must delete or amend this cell deliberately — CI cannot be
// surprised silently.
// Arm 2 adds the semantic floor under the rule: every bin directory under
// samples/ that THIS project's own sources build with a flat Path.Combine call
// (the fixtures' LocateSampleBin shapes) must have a ProjectReference under its
// directory. It cannot outrun anything either — it is derived from the sources
// that launch. KNOWN BLIND SPOT, mirrored from the LiveTests guard and recorded
// not chased: a bin path whose root is produced by a NESTED call is invisible
// to this scan; and a tools/ launch is out of scope today because no smoke
// fixture execs one (only comments mention tools/aca-live-harness) — arm this
// on "tools" the day one does.
// Arm 3 pins the other direction (the review's measure): every ProjectReference
// this csproj carries into samples/ must point at a directory that exists, so
// the reference set cannot grow stale in the face of a moved or deleted sample.
// Trait: runs in the unfiltered CI leg and full runs only; no sample smoke.sh
// filter (Sample=<X>|Sample=Stamp) selects it, keeping per-sample legs scoped.
[Trait("Sample", "BuildProof")]
public sealed class SampleSmokeProjectBuildProofTests
{
    [Fact]
    public void SmokeProject_ReferencesEverySampleProject_AndEveryBinDirItsFixturesBuild()
    {
        var repoRoot = RepoRoot();
        var sep = Path.DirectorySeparatorChar;
        var csprojPath = Path.Combine(repoRoot, "tests", "CredProx.SampleSmokes", "CredProx.SampleSmokes.csproj");
        var csproj = File.ReadAllText(csprojPath).Replace('\\', '/');
        var offenders = new List<string>();

        // Arm 1: the rule — every samples/**/*.csproj is a ProjectReference here.
        var binSep = string.Concat(sep, "bin", sep);
        var objSep = string.Concat(sep, "obj", sep);
        var sampleProjects = Directory
            .EnumerateFiles(Path.Combine(repoRoot, "samples"), "*.csproj", SearchOption.AllDirectories)
            .Where(f => !f.Contains(binSep, StringComparison.Ordinal) && !f.Contains(objSep, StringComparison.Ordinal))
            .Select(f => Path.GetRelativePath(repoRoot, f).Replace(sep, '/'))
            .OrderBy(p => p, StringComparer.Ordinal)
            .ToList();
        // Deliberate-bump floor (same recorded rationale as the equality-at-11 floors):
        // grows when samples are ADDED (bump it with the addition), trips when one is
        // DELETED. FLOOR MASK: while this floor equals the exact enumeration, any
        // rename/delete-style mutation trips THIS assert before the arms run — a RED
        // naming a shrink is a floor trip, never evidence about arm 3. The arm-3
        // witness shape is an APPENDED dead reference (enumeration untouched).
        Assert.True(sampleProjects.Count >= 37,
            $"the sample-project set shrank to {sampleProjects.Count} (deliberate-bump floor 37, measured at fc4c529) — reconcile deliberately");
        foreach (var relative in sampleProjects)
        {
            var expectedReference = $"Include=\"../../{relative}\"";
            if (!csproj.Contains(expectedReference, StringComparison.Ordinal))
            {
                offenders.Add($"{relative} exists but CredProx.SampleSmokes.csproj has no ProjectReference to it; CI's clean-checkout build of this project alone would leave its output unbuilt — add <ProjectReference Include=\"../../{relative}\" ReferenceOutputAssembly=\"false\" /> unless the assembly is genuinely loaded");
            }
        }

        // Arm 2: derived from this project's own sources — every flat
        // Path.Combine call naming "samples" before "bin" declares a launch
        // directory; each must be referenced. Self excluded: this file's own
        // scan literals would echo back as derived launches. Comment and raw
        // string state is stripped first (ScannableCode below), so commented
        // call shapes cannot move the cell in either direction.
        var declaredDirs = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var sourceFile in CompiledTestSources(Path.Combine(repoRoot, "tests", "CredProx.SampleSmokes")))
        {
            if (Path.GetFileName(sourceFile) == nameof(SampleSmokeProjectBuildProofTests) + ".cs")
            {
                continue;
            }
            var text = ScannableCode(File.ReadAllText(sourceFile));
            foreach (Match call in Regex.Matches(text, @"Path\.Combine\((?<args>[^()]*)\)"))
            {
                var quoted = Regex.Matches(call.Groups["args"].Value, @"""([^""]+)""");
                var literals = quoted.Select(m => m.Groups[1].Value).ToList();
                if (!literals.Contains("samples") || !literals.Contains("bin"))
                {
                    continue;
                }
                declaredDirs.Add(string.Join("/", literals
                    .Where(l => l != "..")
                    .SkipWhile(l => l != "samples")
                    .TakeWhile(l => l != "bin")));
            }
        }
        Assert.True(declaredDirs.Count >= 12,
            $"the bin-directory scan found only {declaredDirs.Count} launch directories — the scan is vacuous or the sources moved; reconcile deliberately");
        var referenceIncludes = Regex.Matches(csproj, @"ProjectReference Include=""(?<inc>[^""]+)""")
            .Select(m => m.Groups["inc"].Value)
            .ToList();
        foreach (var dir in declaredDirs)
        {
            if (!referenceIncludes.Any(inc => inc.StartsWith($"../../{dir}/", StringComparison.Ordinal)))
            {
                offenders.Add($"a fixture builds {dir}/bin for launch but CredProx.SampleSmokes.csproj has no ProjectReference under {dir}");
            }
        }

        // Arm 3: no reference points at a dead directory.
        foreach (var inc in referenceIncludes)
        {
            if (!inc.StartsWith("../../samples/", StringComparison.Ordinal))
            {
                continue;
            }
            var projectPath = Path.Combine(repoRoot, "tests", "CredProx.SampleSmokes", inc.Replace('/', sep));
            if (!File.Exists(projectPath))
            {
                offenders.Add($"CredProx.SampleSmokes.csproj references {inc} but that project file no longer exists");
            }
        }

        Assert.True(offenders.Count == 0, string.Join("; ", offenders));
    }

    // Helpers mirrored verbatim in semantics from LiveFixtureBuildProofTests.
    private static IEnumerable<string> CompiledTestSources(string projectDir)
    {
        var sep = Path.DirectorySeparatorChar;
        var binSep = string.Concat(sep, "bin", sep);
        var objSep = string.Concat(sep, "obj", sep);
        return Directory.EnumerateFiles(projectDir, "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.Contains(binSep, StringComparison.Ordinal)
                && !f.Contains(objSep, StringComparison.Ordinal));
    }

    private static string RepoRoot()
    {
        var parts = AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar).Split(Path.DirectorySeparatorChar);
        var binIndex = Array.IndexOf(parts, "bin");
        Assert.True(binIndex >= 3, $"unexpected test assembly location '{AppContext.BaseDirectory}'");
        return string.Join(Path.DirectorySeparatorChar, parts[..(binIndex - 2)]);
    }

    // Block-comment- and string-aware line strip; byte-for-byte semantics of
    // the LiveTests original (raw-literal bodies kept verbatim as data, escapes
    // never close their string, "//" ends the line outside a string).
    internal static string ScannableCode(string text)
    {
        var kept = new List<string>();
        var inBlock = false;
        var inRaw = false;
        foreach (var line in text.Split('\n'))
        {
            var inString = false;
            var code = new StringBuilder(line.Length);
            for (var i = 0; i < line.Length; i++)
            {
                var c = line[i];
                if (inBlock)
                {
                    if (c == '*' && i + 1 < line.Length && line[i + 1] == '/')
                    {
                        inBlock = false;
                        i++;
                    }
                    continue;
                }
                if (!inString && c == '"' && i + 2 < line.Length
                    && line[i + 1] == '"' && line[i + 2] == '"'
                    && !(i + 3 < line.Length && line[i + 3] == '"'))
                {
                    inRaw = !inRaw;
                    code.Append("\"\"\"");
                    i += 2;
                    continue;
                }
                if (inRaw)
                {
                    code.Append(c);
                    continue;
                }
                if (c == '"')
                {
                    inString = !inString;
                    code.Append(c);
                    continue;
                }
                if (inString && c == '\\')
                {
                    code.Append(c);
                    if (i + 1 < line.Length)
                    {
                        code.Append(line[i + 1]);
                        i++;
                    }
                    i++;
                    continue;
                }
                if (inString)
                {
                    code.Append(c);
                    continue;
                }
                if (c == '/' && i + 1 < line.Length)
                {
                    if (line[i + 1] == '/')
                    {
                        break;
                    }
                    if (line[i + 1] == '*')
                    {
                        inBlock = true;
                        i++;
                        continue;
                    }
                }
                code.Append(c);
            }
            var keptLine = code.ToString();
            if (keptLine.TrimStart().StartsWith("*", StringComparison.Ordinal))
            {
                continue;
            }
            kept.Add(keptLine);
        }
        return string.Join("\n", kept);
    }
}

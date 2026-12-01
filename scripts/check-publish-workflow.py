#!/usr/bin/env python3
"""Offline check for the nuget.org publish workflow.

Parses .github/workflows/publish-nuget.yml and asserts the shape the release
rules depend on: workflow_dispatch as the only trigger, exactly the tag and
sha256 inputs, one job on ubuntu-latest behind the nuget-release environment
gate with exactly the two permissions it needs, every third-party action
pinned to a full commit SHA, and no skip-duplicate, debug variable or
repository checkout anywhere in the file.

Then it extracts the verification step's real shell block from the YAML and
runs it three times against COPIES of a directory of release assets (the
--publish-dir argument is only ever read): once with the true hashes (GREEN,
must pass), once with one hash hex character flipped and once with one hash
line dropped (RED, both must fail closed). Running the extracted block - not
a paraphrase of it - is what makes the check evidence.

With --mutants the checker also proves its own teeth: seven named workflow
mutants (foreign source, run-block injection, static key, missing repo
argument, tag validation removed, tag validation reduced to a comment, tag
regex re-embedded) must each make the whole checker fail on the probe or
assert that guards it, and behaviour probes re-run the extracted block on
hash-case tolerance, empty and mismatched TAG, and two two-sided pairs - the
regex-name pair and a prerelease-tag pair - with the pre-fix block supplied
via --old-workflow as the accepting side. --probes runs the probe group
alone: the mutant children use it, so a mutant that leaves the text asserts
satisfied by a comment still faces the behavioural checks. --dump-verify
prints the extracted block and needs no --publish-dir.

Usage:
    scripts/check-publish-workflow.py --publish-dir <dir-of-release-assets>
                                      [--mutants --old-workflow <pre-fix.yml>]
    scripts/check-publish-workflow.py --dump-verify

Prints one CHECK-PUBLISH-WORKFLOW summary line per group plus a RESULT line;
exits 0 only when every structural check and all three exercises land as
expected. actionlint is used when installed and reported when absent.
"""

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

WORKFLOW_REL = Path(".github") / "workflows" / "publish-nuget.yml"
LOGIN_REPO = "NuGet/login@"
LOGIN_PIN = "8d196754b4036150537f80ac539e15c2f1028841"
VERIFY_NAME = "Verify the set is complete, named, and hash-matches the record"
TAG_RE = re.compile(r"\.([0-9][0-9A-Za-z]*\.[0-9][0-9A-Za-z]*"
                    r"\.[0-9][0-9A-Za-z.+-]*)\.(nupkg|snupkg)$")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
FORBIDDEN = ("--skip-duplicate", "ACTIONS_STEP_DEBUG", "actions/checkout")
EXPECTED_PERMS = {"contents": "read", "id-token": "write"}

CHECKS = []


def note(name, ok, detail=""):
    CHECKS.append((name, bool(ok), detail))


def sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def check_structure(cfg, raw_text):
    # YAML 1.1 reads the bare key `on:` as the boolean True, not the string.
    triggers = cfg.get("on", cfg.get(True))
    note("yaml", isinstance(cfg, dict))
    ok = isinstance(triggers, dict) and list(triggers) == ["workflow_dispatch"]
    note("trigger", ok, str(list(triggers) if isinstance(triggers, dict) else triggers))
    inputs = {}
    if ok:
        inputs = (triggers["workflow_dispatch"] or {}).get("inputs", {})
    ok = (
        isinstance(inputs, dict)
        and set(inputs) == {"tag", "sha256"}
        and all(
            isinstance(spec, dict) and spec.get("required") is True
            and spec.get("type") == "string"
            for spec in inputs.values()
        )
    )
    note("inputs", ok, ",".join(sorted(inputs)))

    jobs = cfg.get("jobs", {})
    note("job-count", len(jobs) == 1, ",".join(jobs))
    steps = []
    if len(jobs) == 1:
        job = next(iter(jobs.values()))
        note("runs-on", job.get("runs-on") == "ubuntu-latest", str(job.get("runs-on")))
        note("environment", job.get("environment") == "nuget-release",
             str(job.get("environment")))
        note("permissions", job.get("permissions") == EXPECTED_PERMS,
             str(job.get("permissions")))
        note("top-permissions", cfg.get("permissions") == {},
             str(cfg.get("permissions")))
        steps = [s for s in job.get("steps", []) if isinstance(s, dict)]
    else:
        return None

    dl_runs = [s["run"] for s in steps if "run" in s and "gh release download" in s["run"]]
    push_runs = [s["run"] for s in steps if "run" in s and "dotnet nuget push" in s["run"]]
    all_runs = [s["run"] for s in steps if "run" in s]
    note("download-repo", len(dl_runs) == 1 and "--repo" in dl_runs[0],
         "download must name the repository explicitly")
    note("push-source", len(push_runs) == 1
         and "--source https://api.nuget.org/v3/index.json" in push_runs[0],
         "push must use the exact nuget.org V3 source")
    note("no-run-interpolation", all("${{" not in r for r in all_runs),
         "expressions may bind env but must not enter run blocks")
    key_steps = [s for s in steps
                 if isinstance(s.get("env"), dict) and "NUGET_API_KEY" in s["env"]]
    logins = [s for s in steps if str(s.get("uses", "")).startswith(LOGIN_REPO)]
    note("key-from-login",
         len(key_steps) == 1 and len(logins) == 1 and logins[0].get("id") == "login"
         and logins[0]["uses"] == LOGIN_REPO + LOGIN_PIN
         and key_steps[0]["env"]["NUGET_API_KEY"]
         == "${{ steps.login.outputs.NUGET_API_KEY }}",
         "the key must come from the pinned login step output")

    uses = [s["uses"] for s in steps if "uses" in s]
    pins_ok, third_party = True, 0
    for spec in uses:
        repo_part, _, ref = spec.partition("@")
        if repo_part.split("/")[0] == "actions":
            continue
        third_party += 1
        if not HEX40_RE.match(ref):
            pins_ok = False
        if repo_part + "@" == LOGIN_REPO and ref != LOGIN_PIN:
            pins_ok = False
    note("third-party-pins", third_party >= 1 and pins_ok, f"count={third_party}")
    note("forbidden-text", not any(word in raw_text for word in FORBIDDEN))

    run_blocks = [s.get("run") for s in steps if s.get("name") == VERIFY_NAME]
    note("verify-step-found", len(run_blocks) == 1 and bool(run_blocks[0]))
    if run_blocks and run_blocks[0]:
        verify_run = run_blocks[0]
        note("tag-validation", r"^[0-9]+\.[0-9]+\.[0-9]+$" in verify_run,
             "TAG must be validated as a plain version before use")
        note("tag-literal-match", "TAG//." in verify_run and "${tag_re}" in verify_run,
             "TAG must be dot-escaped AND the guard must use the escaped form")
        return verify_run
    return None


def check_assets(publish_dir):
    files = sorted(p.name for p in publish_dir.iterdir() if p.is_file())
    nupkgs = [f for f in files if f.startswith("CredProx") and f.endswith(".nupkg")]
    snupkgs = [f for f in files if f.startswith("CredProx") and f.endswith(".snupkg")]
    tags = {m.group(1) for f in nupkgs if (m := TAG_RE.search(f))}
    ok = len(nupkgs) == 6 and len(snupkgs) == 6 and len(tags) == 1
    note("assets", ok, f"nupkg={len(nupkgs)} snupkg={len(snupkgs)} tag={tags}")
    if not ok:
        return None, None, None
    hashes = {f: sha256_of(publish_dir / f) for f in nupkgs}
    return next(iter(tags)), nupkgs, hashes


def run_verify(sh_path, tag, record, pkg_dir):
    env = dict(os.environ)
    env.update({"TAG": tag, "SHA256_INPUTS": record, "PKG_DIR": str(pkg_dir)})
    proc = subprocess.run(["bash", str(sh_path)], env=env, capture_output=True,
                          text=True, timeout=120)
    return proc.returncode, proc.stdout + proc.stderr


MUTANTS = (
    ("PUSH-URL-EVIL", "https://api.nuget.org/v3/index.json",
     "https://example.invalid/v3/index.json", "push-source"),
    ("RUN-BLOCK-INJECTION", 'mkdir -p "$PKG_DIR"',
     'mkdir -p "$PKG_DIR"  # interpolation ${{ github.repository }}',
     "no-run-interpolation"),
    ("KEY-FROM-STATIC-SECRET", "steps.login.outputs.NUGET_API_KEY",
     "secrets.NUGET_API_KEY", "key-from-login"),
    ("DOWNLOAD-NO-REPO", ' --repo "$GH_REPO"', "", "download-repo"),
    ("TAG-VALIDATE-REMOVED", "'^[0-9]+\\.[0-9]+\\.[0-9]+$'", "'*'",
     "tag-validation"),
    ("TAG-REGEX-EMBED", 'tag_re="${TAG//./\\\\.}"', 'tag_re="$TAG"',
     "tag-literal-match"),
    ("TAG-VALIDATE-COMMENT-ONLY",
     "if ! printf '%s\\n' \"$TAG\" | grep -Eq '^[0-9]+\\.[0-9]+\\.[0-9]+$'; then\n"
     "            echo \"VERIFY-FAIL: tag '$TAG' is not a plain X.Y.Z version\"; exit 1\n"
     "          fi",
     "# tag grammar (plain X.Y.Z: '^[0-9]+\\.[0-9]+\\.[0-9]+$') left unenforced here",
     "rc1-tip-refuses"),
)
MUT_NAMES = tuple(m[0] for m in MUTANTS)
PROBE_NAMES = ("uppercase-hash", "empty-tag", "tag-mismatch",
               "f4-tip-refuses", "f4-old-accepts",
               "rc1-tip-refuses", "rc1-old-accepts")
FAKE_NAME = "CredProx.0x16y0.0X16Y0.nupkg"
RC1_TAG = "0.17.0-rc1"


def check_mutants(raw_text, publish_dir):
    """Each mutant must make the WHOLE checker fail on its named assert."""
    with tempfile.TemporaryDirectory(prefix="mutants-") as tmp:
        for name, old, new, expect in MUTANTS:
            if old not in raw_text:
                note(name, False, "mutant pattern not found in workflow")
                continue
            mpath = Path(tmp) / f"{name}.yml"
            mpath.write_text(raw_text.replace(old, new, 1))
            proc = subprocess.run(
                [sys.executable, str(Path(__file__).resolve()),
                 "--workflow", str(mpath), "--publish-dir", str(publish_dir),
                 "--probes"],
                capture_output=True, text=True, timeout=600)
            note(name, proc.returncode == 1 and f"{expect}=FAIL" in proc.stdout,
                 f"want {expect}=FAIL rc={proc.returncode}")


def extract_verify(path):
    cfg = yaml.safe_load(Path(path).read_text())
    for job in (cfg.get("jobs") or {}).values():
        for step in (job.get("steps") or []):
            if isinstance(step, dict) and step.get("name") == VERIFY_NAME:
                return step.get("run")
    return None


def check_probes(tip_block, old_block, publish_dir, tag, nupkgs, hashes):
    """Behaviour probes against the extracted verify block, run on copies.

    Two pairs are two-sided: the f4 pair plants a regex-mismatched asset name
    (the pre-fix block accepts it - that was the finding - the tip block must
    refuse it), and the rc1 pair renames the whole set to a prerelease tag
    (the pre-fix block accepts that too; the tip block must refuse it before
    anything else runs, which is the only witness that catches validation
    reduced to a comment).
    """
    with tempfile.TemporaryDirectory(prefix="probes-") as tmp:
        base = Path(tmp)
        plain = base / "plain"
        planted = base / "planted"
        rc1 = base / "rc1"
        plain.mkdir()
        planted.mkdir()
        rc1.mkdir()
        for path in publish_dir.iterdir():
            if not path.is_file():
                continue
            if path.name == nupkgs[0]:
                shutil.copy2(path, planted / FAKE_NAME)
            else:
                shutil.copy2(path, planted / path.name)
            shutil.copy2(path, plain / path.name)
            shutil.copy2(path, rc1 / path.name.replace(f".{tag}.", f".{RC1_TAG}."))
        tipsh = base / "tip.sh"
        tipsh.write_text(tip_block)
        oldsh = None
        if old_block:
            oldsh = base / "old.sh"
            oldsh.write_text(old_block)

        lower = "\n".join(f"{f} {hashes[f]}" for f in nupkgs) + "\n"
        upper = "\n".join(f"{f} {hashes[f].upper()}" for f in nupkgs) + "\n"
        planted_rec = "\n".join(
            f"{FAKE_NAME if f == nupkgs[0] else f} {hashes[f]}"
            for f in nupkgs) + "\n"
        rc1_rec = "\n".join(
            f"{f.replace(f'.{tag}.', f'.{RC1_TAG}.')} {hashes[f]}"
            for f in nupkgs) + "\n"

        def probe(name, sh, tag_v, record, pkg, want_ok):
            if sh is None:
                note(name, False, "skipped: --old-workflow not provided")
                return
            rc, out = run_verify(sh, tag_v, record, pkg)
            good = ((rc == 0 and "VERIFY-OK" in out) if want_ok
                    else (rc != 0 and "VERIFY-FAIL" in out))
            note(name, good, f"rc={rc} want={'pass' if want_ok else 'refuse'}")

        probe("uppercase-hash", tipsh, tag, upper, plain, True)
        probe("empty-tag", tipsh, "", lower, plain, False)
        probe("tag-mismatch", tipsh, "9.9.9", lower, plain, False)
        probe("f4-tip-refuses", tipsh, tag, planted_rec, planted, False)
        probe("f4-old-accepts", oldsh, tag, planted_rec, planted, True)
        probe("rc1-tip-refuses", tipsh, RC1_TAG, rc1_rec, rc1, False)
        probe("rc1-old-accepts", oldsh, RC1_TAG, rc1_rec, rc1, True)


def check_exercise(run_block, publish_dir, tag, nupkgs, hashes):
    with tempfile.TemporaryDirectory(prefix="check-publish-") as tmp:
        tmp_path = Path(tmp)
        pkg_dir = tmp_path / "pkg"
        pkg_dir.mkdir()
        for path in publish_dir.iterdir():
            if path.is_file():
                shutil.copy2(path, pkg_dir / path.name)
        sh_path = tmp_path / "verify.sh"
        sh_path.write_text(run_block)

        def record_for(names, flip=None, minus_one=False):
            lines = [f"{f} {hashes[f]}" for f in nupkgs if f in names]
            if flip is not None:
                bad = nupkgs[0]
                low = hashes[bad].lower()
                swapped = ("0" if low[0] != "0" else "1") + low[1:]
                lines = [f"{bad} {swapped}" if ln == f"{bad} {hashes[bad]}" else ln
                         for ln in lines]
            if minus_one:
                lines = lines[:-1]
            return "\n".join(lines) + "\n"

        rc, out = run_verify(sh_path, tag, record_for(set(nupkgs)), pkg_dir)
        note("green", rc == 0 and "VERIFY-OK" in out,
             f"rc={rc} okline={'VERIFY-OK' in out}")
        rc, out = run_verify(sh_path, tag, record_for(set(nupkgs), flip=True), pkg_dir)
        note("red-badhash", rc != 0 and "VERIFY-FAIL" in out and nupkgs[0] in out,
             f"rc={rc} namedfile={'FAILS' if nupkgs[0] in out else 'no'}")
        rc, out = run_verify(sh_path, tag, record_for(set(nupkgs), minus_one=True),
                             pkg_dir)
        note("red-missing-line", rc != 0 and "VERIFY-FAIL" in out, f"rc={rc}")


def main():
    parser = argparse.ArgumentParser(
        description="Offline check for the nuget.org publish workflow")
    parser.add_argument("--publish-dir", default=None, type=Path,
                        help="directory holding the twelve release assets "
                             "(read only; the exercises run on copies); "
                             "required unless --dump-verify")
    parser.add_argument("--workflow", type=Path, default=None,
                        help="override the workflow path (default: this "
                             "repository's .github/workflows/publish-nuget.yml)")
    parser.add_argument("--mutants", action="store_true",
                        help="prove the checker's teeth: run the named "
                             "workflow mutants (each must fail the whole "
                             "checker on its assert or probe) and the "
                             "behaviour probes")
    parser.add_argument("--probes", action="store_true",
                        help="run the behaviour probes without spawning "
                             "mutant children")
    parser.add_argument("--old-workflow", type=Path, default=None,
                        help="pre-fix workflow (its verify block is the "
                             "accepting side of the two-sided probe pairs)")
    parser.add_argument("--dump-verify", action="store_true",
                        help="print the extracted verify step run block and exit")
    args = parser.parse_args()
    if args.publish_dir is None and not args.dump_verify:
        parser.error("--publish-dir is required (except with --dump-verify)")

    repo_root = Path(__file__).resolve().parent.parent
    wf_path = args.workflow or (repo_root / WORKFLOW_REL)
    if args.dump_verify:
        block = extract_verify(wf_path)
        if block is None:
            print("CHECK-PUBLISH-WORKFLOW: dump-verify=FAIL (step not found)")
            return 1
        sys.stdout.write(block)
        return 0
    try:
        raw_text = wf_path.read_text()
        cfg = yaml.safe_load(raw_text)
    except (OSError, yaml.YAMLError) as err:
        note("yaml", False, str(err)[:160])
        cfg, raw_text, run_block = None, "", None
    else:
        run_block = check_structure(cfg, raw_text) if isinstance(cfg, dict) else None

    publish_dir = args.publish_dir
    if publish_dir.is_dir():
        tag, nupkgs, hashes = check_assets(publish_dir)
        if run_block and tag:
            check_exercise(run_block, publish_dir, tag, nupkgs, hashes)
            if args.mutants:
                check_mutants(raw_text, publish_dir)
            if args.mutants or args.probes:
                old_block = (extract_verify(args.old_workflow)
                             if args.old_workflow else None)
                check_probes(run_block, old_block, publish_dir, tag,
                             nupkgs, hashes)
        elif run_block:
            note("green", False, "skipped: assets unusable")
            note("red-badhash", False, "skipped: assets unusable")
            note("red-missing-line", False, "skipped: assets unusable")
    else:
        note("assets", False, f"not a directory: {publish_dir}")

    actionlint = shutil.which("actionlint")
    if actionlint:
        proc = subprocess.run([actionlint, str(wf_path)], capture_output=True,
                              text=True, timeout=120)
        note("actionlint", proc.returncode == 0, proc.stdout[:200])
    else:
        CHECKS.append(("actionlint", True, "absent"))

    struct_names = ("yaml", "trigger", "inputs", "job-count", "runs-on",
                    "environment", "permissions", "top-permissions",
                    "third-party-pins", "forbidden-text", "verify-step-found",
                    "assets", "download-repo", "push-source",
                    "no-run-interpolation", "key-from-login", "tag-validation",
                    "tag-literal-match")
    exercise_names = ("green", "red-badhash", "red-missing-line")
    for group in (struct_names, exercise_names, MUT_NAMES, PROBE_NAMES):
        parts = []
        for name, ok, detail in CHECKS:
            if name in group:
                parts.append(f"{name}={'ok' if ok else 'FAIL'}")
                if not ok and detail:
                    parts[-1] += f"({detail})"
        if parts:
            print("CHECK-PUBLISH-WORKFLOW:", " ".join(parts))
    print(f"CHECK-PUBLISH-WORKFLOW: ACTIONLINT={'ran' if actionlint else 'absent'}")
    passed = all(ok for name, ok, _ in CHECKS if name != "actionlint")
    print("CHECK-PUBLISH-WORKFLOW: RESULT=" + ("PASS" if passed else "FAIL"))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())

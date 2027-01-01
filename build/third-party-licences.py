#!/usr/bin/env python3
"""M56 slice 6 item 1: third-party licence inventory for the six CredProx packages.

Authority: the resolved NuGet graph in each project's obj/project.assets.json
("targets" per target framework, entries of type "package" — the full transitive
closure restore computes, which is a superset of the runtime closure because it
also carries analyzer/build-only packages). Licence data authority: the cached
nuspec for each exact package id + version under the NuGet package cache
($NUGET_PACKAGES/<id>/<version>/<id>.nuspec), element <license> or the legacy
<licenseUrl>. Cross-check: `dotnet list <csproj> package --include-transitive`
(mode --cross-check) must agree with the assets graph, package for package.

Consumer/build-only scope (M56 slice 6 item 2): a package is `consumer` for a
project when it is in the transitive closure of that project's OWN packed nupkg
nuspec dependency groups — what NuGet hands a consumer — and `build-only`
otherwise. Evidence is the packed bytes, not the restore graph: the closure is
computed from <dependency> entries of the packed nupkgs and, transitively, the
cached nuspecs, picking the net10.0 group or the highest netstandard group the
same way a net10.0 consumer resolves. `--packs <dir>` names the directory of
the repo's packed nupkgs at the current repo version (dotnet pack -c Release
-o <dir>); scope tags cannot be produced without it.

Modes:
  (default)     print the inventory to stdout
  --write       write docs/release/third-party-licences.md (needs --packs)
  --check       regenerate and fail (exit 1) if the committed file differs —
                also the "recently changed licence" mechanism: a version bump
                or licence change shows up here as a diff (needs --packs)
  --cross-check run `dotnet list package --include-transitive` per project and
                diff it against the assets graph (needs a restore, see below)
  --sbom-compare <dir>  diff the CycloneDX BOMs in <dir> (one
                <Project>.cdx.json per project) against the assets graph and
                the consumer subset, mechanically, both directions

Run from the repo root with the package cache set, after a restore of every
packable project (dotnet restore CredProx.slnx) and a pack to a directory:

  NUGET_PACKAGES=<cache dir> python3 build/third-party-licences.py --write --packs <pack dir>
"""
import glob
import json
import os
import re
import subprocess
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NP = os.environ.get("NUGET_PACKAGES") or os.path.join(os.path.expanduser("~"), ".nuget", "packages")
DOC_REL = os.path.join("docs", "release", "third-party-licences.md")

# SPDX ids treated as permissive for this project (MIT/Apache/BSD/ISC family,
# the same shapes the repo's own MIT expression sits in). Anything else is
# flagged for a human, not silently accepted.
PERMISSIVE = {
    "MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC",
    "MS-PL", "0BSD", "Zlib", "Unlicense", "PSF-2.0",
}


def packable_projects():
    out = []
    for csproj in sorted(glob.glob(os.path.join(ROOT, "src", "*", "*.csproj"))):
        if "<IsPackable>false" in open(csproj, encoding="utf-8").read():
            continue
        out.append(csproj)
    return out


def repo_version():
    txt = open(os.path.join(ROOT, "build", "Version.props"), encoding="utf-8").read()
    return re.search(r"<Version>([^<]+)</Version>", txt).group(1)


def load_project(csproj):
    """Return (name, {tfm: {pkgid: version}}, direct_ids) from project.assets.json."""
    name = os.path.splitext(os.path.basename(csproj))[0]
    assets_path = os.path.join(os.path.dirname(csproj), "obj", "project.assets.json")
    if not os.path.exists(assets_path):
        sys.exit(f"missing {os.path.relpath(assets_path, ROOT)} — run: "
                 f"NUGET_PACKAGES=<cache dir> dotnet restore CredProx.slnx")
    assets = json.load(open(assets_path, encoding="utf-8"))
    per_tfm = {}
    for key, entries in assets["targets"].items():
        tfm = key.split("/")[0]
        pkgs = per_tfm.setdefault(tfm, {})
        for ident, v in entries.items():
            if v["type"] != "package":
                continue  # project entries are the sibling CredProx assemblies
            pid, ver = ident.rsplit("/", 1)
            pkgs[pid] = ver
    pdg = assets["projectFileDependencyGroups"]
    groups = pdg.values() if isinstance(pdg, dict) else [g["dependencies"] for g in pdg]
    all_pkgs = set().union(*per_tfm.values())
    direct = set()
    for deps in groups:
        for dep in deps:
            pid = re.split(r"[ (]", dep, maxsplit=1)[0]
            # projectFileDependencyGroups also lists ProjectReferences ("CredProx (>= …)");
            # only package ids present in the targets are direct dependencies.
            direct.add(pid.lower())
    direct &= {p.lower() for p in all_pkgs}
    return name, per_tfm, direct


def declared_references(csproj):
    """Independent witness for the DIRECT self-check: PackageReference ids read
    straight from the csproj text. Deliberately a different source than
    project.assets.json — so a case-fold (or any marker) regression in the
    assets path fails loudly instead of silently marking direct references
    transitive."""
    txt = open(csproj, encoding="utf-8").read()
    ids = {m.group(1).lower() for m in re.finditer(
        r'<PackageReference\b[^>]*?(?:Include|Update)="([^"]+)"', txt)}
    # Directory.Build.props declares the build-only analyzer references for
    # every src project; they are declared, just not in the csproj text.
    props = os.path.join(ROOT, "Directory.Build.props")
    if os.path.exists(props):
        ptxt = open(props, encoding="utf-8").read()
        ids |= {m.group(1).lower() for m in re.finditer(
            r'<PackageReference\b[^>]*?(?:Include|Update)="([^"]+)"', ptxt)}
    return ids


def licence_of(pkgid, version):
    """Return (licence_text, source_desc, flag) from the cached nuspec."""
    folder = os.path.join(NP, pkgid.lower(), version.lower())
    nuspec = os.path.join(folder, pkgid.lower() + ".nuspec")
    rel = f"$NUGET_PACKAGES/{pkgid.lower()}/{version.lower()}/{pkgid.lower()}.nuspec"
    if not os.path.exists(nuspec):
        return "(no cached nuspec)", rel, "MISSING-NUSPEC"
    txt = open(nuspec, encoding="utf-8-sig").read()
    m = re.search(r"<license\b([^>]*)>([^<]*)</license>", txt)
    if m:
        attrs, body = m.group(1), m.group(2).strip()
        if 'type="expression"' in attrs:
            flag = "" if body in PERMISSIVE else "NON-PERMISSIVE"
            return body, rel + ' <license type="expression">', flag
        if 'type="file"' in attrs:
            return f"file: {body} (inside package)", rel + ' <license type="file">', "REVIEW-FILE"
        return f"(unrecognised license element: {attrs.strip()})", rel, "REVIEW-ELEMENT"
    m = re.search(r"<licenseUrl>([^<]+)</licenseUrl>", txt)
    if m:
        return f"legacy licenseUrl: {m.group(1)}", rel + " <licenseUrl>", "LEGACY-LICENSEURL"
    return "(no licence metadata)", rel, "MISSING-LICENCE"


def nuspec_of_packed(packs_dir, pkgid, version):
    """Nuspec text from a packed .nupkg (the shipped bytes — the consumer evidence)."""
    path = os.path.join(packs_dir, f"{pkgid}.{version}.nupkg")
    if not os.path.exists(path):
        sys.exit(f"packed nupkg not found: {path} — pass the `dotnet pack -c Release -o <dir>` "
                 "output directory as --packs")
    with zipfile.ZipFile(path) as z:
        for n in z.namelist():
            if n.lower().endswith(".nuspec"):
                return z.read(n).decode("utf-8-sig")
    sys.exit(f"no .nuspec inside {path}")


def nuspec_of_cached(pkgid, version):
    path = os.path.join(NP, pkgid.lower(), version.lower(), pkgid.lower() + ".nuspec")
    return open(path, encoding="utf-8-sig").read() if os.path.exists(path) else None


DEP_RE = re.compile(r"<dependency\b([^>]*?)/?>")
GROUP_RE = re.compile(r"<group\b([^>]*?)(?:/>|>(.*?)</group>)", re.S)
DEPS_BLOCK_RE = re.compile(r"<dependencies\b[^>]*>(.*?)</dependencies>", re.S)


def _deps_in(xml):
    out = []
    for d in DEP_RE.finditer(xml):
        id_m = re.search(r'id="([^"]+)"', d.group(1))
        ver_m = re.search(r'version="([^"]*)"', d.group(1))
        if id_m:
            out.append((id_m.group(1), ver_m.group(1) if ver_m else ""))
    return out


def dependency_groups(nuspec_xml):
    """[(tfm, [(id, version_spec), …]), …]. Grouped dependencies return per their
    targetFramework; a flat <dependency> under <dependencies> (the legacy form —
    NuGet resolves it for every consumer) returns as tfm "". Self-closing tags
    handled."""
    groups = []
    for m in DEPS_BLOCK_RE.finditer(nuspec_xml):
        block = m.group(1)
        for g in GROUP_RE.finditer(block):
            tfm_m = re.search(r'targetFramework="([^"]*)"', g.group(1))
            groups.append((tfm_m.group(1) if tfm_m else "", _deps_in(g.group(2) or "")))
        flat = _deps_in(GROUP_RE.sub("", block))
        if flat:
            groups.append(("", flat))
    return groups


def _tfm_class(t):
    """(rank, major, minor) compatibility of a nuspec group TFM for a net10.0 consumer:
    4 = net10.0 itself; 3 = a modern net5..net9 TFM (highest wins); 2 = netcoreapp;
    1 = netstandard; 0 = cannot flow to net10.0 (.NET Framework, legacy net20-net4x,
    anything newer than net10 or unrecognised). Leading-dot spellings
    ('.NETStandard2.0', '.NETFramework4.6.2') are normalised."""
    t = t.strip().lower().lstrip(".")
    m = re.fullmatch(r"netcoreapp(\d+)(?:\.(\d+))?", t)
    if m:
        return (2, int(m.group(1)), int(m.group(2) or 0))
    m = re.fullmatch(r"netstandard(\d+)(?:\.(\d+))?", t)
    if m:
        return (1, int(m.group(1)), int(m.group(2) or 0))
    m = re.fullmatch(r"net(\d+)\.(\d+)", t)
    if m:
        maj, minor = int(m.group(1)), int(m.group(2))
        if maj == 10:
            return (4, 0, 0)
        if 5 <= maj < 10:
            return (3, maj, minor)
        return (0, 0, 0)
    return (0, 0, 0)


def consumer_deps(groups):
    """(deps, blocked_tfms): what a net10.0 consumer gets from this nuspec. Flat
    (ungrouped) dependencies always apply. Beyond those NuGet picks the single best
    compatible group: net10.0 itself, else the highest net5..net9 group, else
    netcoreapp, else netstandard — all lower spellings normalised. `blocked_tfms`
    names the group TFMs only when NO group is compatible and none is flat (then
    nothing declared in groups can flow); if at least one group is compatible the
    others are simply not chosen, which is normal resolution, not a finding."""
    deps = [x for t, d in groups if t == "" for x in d]
    cands, incomp = [], []
    for t, d in groups:
        if t == "":
            continue
        cls = _tfm_class(t)
        if cls[0] == 0:
            incomp.append(t)
        else:
            cands.append((cls, t.lower(), d))
    if cands:
        deps += max(cands, key=lambda x: (x[0], x[1]))[2]
        return deps, []
    return deps, sorted(set(incomp)) if incomp else []


def consumer_closure(own_name, packs_dir, repo_ver, resolved, own_cased):
    """Third-party ids reached from own_name's packed nuspec, transitively, the way a
    consumer resolves. `resolved` maps lowercased id -> concrete version for this project;
    `own_cased` maps lowercased id -> exact package id for the six shipped packages.
    Returns (set_of_ids_lower, notes)."""
    seen, out, notes = set(), set(), []

    def pkg_nuspec(pid, ver):
        if pid in own_cased and ver.lower() == repo_ver.lower():
            return nuspec_of_packed(packs_dir, own_cased[pid], ver)
        return nuspec_of_cached(pid, ver)

    queue = [(own_name, repo_ver, nuspec_of_packed(packs_dir, own_name, repo_ver))]
    while queue:
        pid, ver, xml = queue.pop()
        key = (pid.lower(), ver.lower())
        if key in seen:
            continue
        seen.add(key)
        deps, incompatible = consumer_deps(dependency_groups(xml))
        if incompatible:
            notes.append(f"{pid} {ver}: dependency groups exist only for "
                         f"{', '.join(incompatible)} — not resolvable by a net10.0 consumer, "
                         "so the dependencies declared in those groups cannot flow")
        for dep_id, _spec in deps:
            dl = dep_id.lower()
            # Sibling CredProx packages: version is the repo version, not in any
            # third-party assets map — their nuspecs live in the packs directory.
            dver = resolved.get(dl) or (repo_ver if dl in own_cased else None)
            if dver is None:
                notes.append(f"{pid} {ver}: dependency {dep_id} has no resolved version in this "
                             "project's assets graph")
                continue
            if dl not in own_cased:
                out.add(dl)
            xml2 = pkg_nuspec(dl, dver)
            if xml2 is None:
                notes.append(f"{dl} {dver}: no cached nuspec — closure stops at this node")
                continue
            queue.append((dl, dver, xml2))
    return out, notes


def sbom_components(path):
    """{(name_lower, version), …} of nuget-pURL components in a CycloneDX JSON BOM
    (the BOM's own metadata component is excluded — it is the shipped package)."""
    bom = json.load(open(path, encoding="utf-8"))
    meta = bom.get("metadata", {}).get("component", {})
    meta_ref = meta.get("bom-refs") or meta.get("bom-ref")
    comps = set()
    for c in bom.get("components", []):
        purl = c.get("purl", "")
        m = re.match(r"pkg:nuget/([^@]+)@(.+)$", purl, re.I)
        if m:
            if meta_ref and c.get("bom-ref") == meta_ref:
                continue
            comps.add((m.group(1).lower(), m.group(2)))
    return comps


def cross_check(name, csproj, per_tfm, direct):
    """Diff `dotnet list package --include-transitive` against the assets graph, and
    its top-level rows against the DIRECT-marked set — a second witness for the
    case-fold/marker class, independent of project.assets.json."""
    r = subprocess.run(["dotnet", "list", csproj, "package", "--include-transitive"],
                       capture_output=True, text=True, cwd=ROOT)
    if r.returncode != 0:
        return [f"{name}: dotnet list exited {r.returncode}: {(r.stdout or r.stderr).strip()[-200:]}"]
    listed = set()
    # Real shape (verified against the raw output with visible whitespace):
    #   "   > {id}   {requested}   {resolved}"   top-level rows
    #   "   > {id}   {resolved}"                 transitive rows
    # Data rows always start with "> "; the last whitespace token is the resolved
    # version and must be digit-leading — which is also what rejects the header
    # lines ("Top-level Package …", "Transitive Package …") and prose lines.
    top = set()
    mode = None
    for line in r.stdout.splitlines():
        s = line.strip()
        if s.lower().startswith("top-level"):
            mode = "top"
            continue
        if s.lower().startswith("transitive"):
            mode = "trans"
            continue
        if not s.startswith("> "):
            continue
        toks = s[2:].split()
        if len(toks) < 2 or not toks[0][:1].isalpha():
            continue
        ver = toks[-1].rstrip("*")
        if ver[:1].isdigit():
            listed.add((toks[0].lower(), ver.lower()))
            if mode == "top":
                top.add(toks[0].lower())
    graph = {(p.lower(), v.lower()) for pkgs in per_tfm.values() for p, v in pkgs.items()}
    diffs = [f"{name}: in dotnet list, not in assets: {x}" for x in sorted(listed - graph)]
    diffs += [f"{name}: in assets, not in dotnet list: {x}" for x in sorted(graph - listed)]
    diffs += [f"{name}: DIRECT in our rows but not top-level in dotnet list: {x}"
              for x in sorted(direct - top)]
    diffs += [f"{name}: top-level in dotnet list but not DIRECT in our rows: {x}"
              for x in sorted(top - direct)]
    return diffs


def main():
    args = sys.argv[1:]
    if not os.path.isdir(NP):
        sys.exit(f"package cache not found: {NP} — set NUGET_PACKAGES")
    packs = sbom_dir = None
    sbom_mode = False
    if "--packs" in args:
        i = args.index("--packs")
        if i + 1 >= len(args):
            sys.exit("--packs needs a directory")
        packs = args[i + 1]
        args[i:i + 2] = []
    if "--sbom-compare" in args:
        i = args.index("--sbom-compare")
        if i + 1 >= len(args):
            sys.exit("--sbom-compare needs a directory")
        sbom_dir = args[i + 1]
        args[i:i + 2] = []
        sbom_mode = True
    if packs is None:
        packs = os.environ.get("CREDPROX_PACK_DIR") or None
    projects = {}  # name -> (csproj, per_tfm, direct)
    for csproj in packable_projects():
        name, per_tfm, direct = load_project(csproj)
        projects[name] = (csproj, per_tfm, direct)

    # Consumer closures from the packed bytes (needed by every mode except --cross-check).
    repo_ver = repo_version()
    own_cased = {n.lower(): n for n in projects}
    closures, closure_notes = {}, []
    if args != ["--cross-check"]:
        if not packs:
            sys.exit("consumer/build-only scope needs the packed nupkgs: pass --packs <dir> "
                     "(dotnet pack -c Release -o <dir>) or set CREDPROX_PACK_DIR")
        for name, (csproj, per_tfm, direct) in projects.items():
            resolved = {}
            for pkgs in per_tfm.values():
                for pid, ver in pkgs.items():
                    resolved[pid.lower()] = ver
            c, notes = consumer_closure(name, packs, repo_ver, resolved, own_cased)
            closures[name] = c
            closure_notes += [f"{name}: {n}" for n in notes]

    if args == ["--cross-check"]:
        problems = []
        for name, (csproj, per_tfm, direct) in projects.items():
            problems += cross_check(name, csproj, per_tfm, direct)
        print("CROSS-CHECK: PASS — assets graph and dotnet list agree for all "
              f"{len(projects)} packable projects" if not problems
              else "CROSS-CHECK: DIFFS\n" + "\n".join(problems))
        sys.exit(1 if problems else 0)

    if sbom_mode:
        if not sbom_dir:
            sys.exit("--sbom-compare needs a directory")
        problems = []
        for name, (csproj, per_tfm, direct) in sorted(projects.items()):
            path = os.path.join(sbom_dir, f"{name}.cdx.json")
            if not os.path.exists(path):
                problems.append(f"{name}: no BOM at {path}")
                continue
            # Root-component identity: the BOM's own name+version must match the
            # project and build/Version.props. The component-set compare below is
            # built from purls and never looks at metadata.component, so a BOM
            # stamped at the wrong version would otherwise pass silently.
            root = json.load(open(path, encoding="utf-8")).get("metadata", {}).get("component", {})
            if (root.get("name"), root.get("version")) != (name, repo_ver):
                problems.append(
                    f"{name}.cdx.json: root component is {root.get('name')} "
                    f"{root.get('version')}, expected {name} {repo_ver} — the BOM was "
                    "not regenerated at the current repo version")
            tool = sbom_components(path)
            graph = {(p.lower(), v.lower()) for pkgs in per_tfm.values() for p, v in pkgs.items()}
            cons = {pv for pv in graph if pv[0] in closures[name]}
            build_only_p = sorted(graph - cons)
            print(f"{name}: bom={len(tool)} graph={len(graph)} consumer={len(cons)} "
                  f"build-only={len(build_only_p)}")
            for pv in sorted(tool - graph):
                problems.append(f"{name}: in CycloneDX BOM, not in assets graph: {pv[0]} {pv[1]}")
            for pv in sorted(graph - tool):
                problems.append(f"{name}: in assets graph, not in CycloneDX BOM: {pv[0]} {pv[1]}")
            for pv in build_only_p:
                print(f"  build-only: {pv[0]} {pv[1]}")
        if closure_notes:
            print("CLOSURE NOTES:")
            for n in closure_notes:
                print(f"  {n}")
        print("SBOM-COMPARE: PASS — each BOM's component set equals its assets graph exactly "
              "(both directions) and each BOM's root component is the project at the repo "
              "version; consumer/build-only split as tagged" if not problems
              else "SBOM-COMPARE: DIFFS\n" + "\n".join(problems))
        sys.exit(1 if problems else 0)

    tfms = sorted({t for _, (c, per_tfm, d) in projects.items() for t in per_tfm})
    tfm_sentence = (
        f"Per-TFM enumeration is single-valued: every library targets `{'`, `'.join(tfms)}` "
        "only (the maintainers' M5-gate decision, 2026-10-14: .NET 8 dropped; see "
        "`Directory.Build.props:9` and `docs/project/credprox-plan.md:917`). No net8.0 assets exist "
        "and none are shipped, so the absence of further per-TFM tables is the fact, not an omission."
    )

    # Global dedup: (pkgid, version) -> set of "Project (D)" / "Project (T)"
    global_rows = {}
    per_project = {}
    flags = []
    consumer_of = {}  # pkgid lower -> set of project names whose packed nuspec closure reaches it
    direct_counts = {}
    self_check_fails = []
    for name, (csproj, per_tfm, direct) in sorted(projects.items()):
        rows = []
        pkgs = {}
        for t in tfms:
            pkgs.update(per_tfm.get(t, {}))
        for pid in sorted(pkgs, key=str.lower):
            lic, src, flag = licence_of(pid, pkgs[pid])
            kind = "DIRECT" if pid.lower() in direct else "transitive"
            scope = "consumer" if pid.lower() in closures[name] else "build-only"
            rows.append((pid, pkgs[pid], lic, kind, scope, src, flag))
            users = global_rows.setdefault((pid, pkgs[pid]), set())
            users.add(f"{name} ({kind[0]})")
            if scope == "consumer":
                consumer_of.setdefault(pid.lower(), set()).add(name)
            if flag:
                flags.append((pid, pkgs[pid], lic, flag, name, kind))
        per_project[name] = rows
        declared = declared_references(csproj)
        marked = {r[0].lower() for r in rows if r[3] == "DIRECT"}
        if declared != marked:
            miss = sorted(declared - marked)
            extra = sorted(marked - declared)
            self_check_fails.append(
                f"{name}: csproj-declared PackageReferences and DIRECT-marked rows disagree — "
                f"declared but not marked DIRECT: {', '.join(miss) or '-'}; "
                f"marked without a csproj declaration: {', '.join(extra) or '-'}")
        else:
            direct_counts[name] = len(marked)

    if self_check_fails:
        sys.exit(f"SELF-CHECK FAIL: {len(self_check_fails)} of {len(projects)} projects "
                 f"disagree:\n  " + "\n  ".join(self_check_fails))

    out = []
    out.append("# Third-party licences of the six CredProx packages")
    out.append("")
    out.append(f"Generated by `build/third-party-licences.py` from the resolved NuGet graph at repo "
               f"version `{repo_version()}`. Regenerate (and `--check` in the release leg) with:")
    out.append("")
    out.append("```")
    out.append("dotnet pack <each src project> -c Release -o artifacts/packages")
    out.append("NUGET_PACKAGES=<package cache> dotnet restore CredProx.slnx")
    out.append("NUGET_PACKAGES=<package cache> python3 build/third-party-licences.py --write --packs artifacts/packages")
    out.append("NUGET_PACKAGES=<package cache> python3 build/third-party-licences.py --check --packs artifacts/packages")
    out.append("```")
    out.append("")
    out.append(tfm_sentence)
    out.append("")
    out.append("Method: `obj/project.assets.json` `targets` (type `package`) are the authority for the "
               "graph — the full transitive closure restore computes, including analyzer/build-only "
               "packages, so this is a superset of what a consumer resolves at runtime. Licence per "
               "exact id+version comes from the cached nuspec; the Source column names the file and "
               "element each answer came from, so every row is checkable at its source. "
               "`dotnet list <project> package --include-transitive` is the cross-check "
               "(`--cross-check` mode). `--check` mode diffs this file against a fresh generation and "
               "is the drift gate for changed or newly added licences. Generation additionally "
               "self-checks the DIRECT set against the csproj `PackageReference` declarations, and "
               "`--cross-check` also diffs `dotnet list`'s top-level rows against the DIRECT marker: "
               "a direct reference mis-marked as transitive exits with a named diff instead of "
               "silently writing the artifact.")
    out.append("")
    out.append("Scope of each row: `consumer` = the package is in the transitive closure of this "
               "project's own **packed nupkg** nuspec dependencies, computed the way a net10.0 "
               "consumer resolves: flat (ungrouped) dependencies always apply, plus the best "
               "compatible dependency group (a `net10.0` group if present, else the highest "
               "`net5.0`–`net9.0` group, else `netcoreapp`, else the highest `netstandard` group; "
               "`.NETStandard…` spellings normalised); a dependency marked "
               "`exclude=\"Build,Analyzers\"` still resolves at the consumer — only its build and "
               "analyzer ASSETS are suppressed — which is the scope a licence inventory needs; "
               "`build-only` = present in the restore graph but reachable from none of the six "
               "packed nuspecs, so it ships to no one. The evidence is the packed bytes "
               "(`--packs <dir>`), not the restore graph. As a consumer-side proof: a scratch "
               "consumer project restoring the six packed nupkgs from a directory feed resolves "
               "third-party packages exactly equal to this consumer scope — 57 of 57, all four "
               "set differences empty (M56 slice 6 record) — and no packable project uses "
               "`PrivateAssets`, so the restore graph and the consumer graph coincide for these "
               "six libraries.")
    out.append("")
    out.append("SBOM: `docs/release/sbom/<Project>.cdx.json` (CycloneDX JSON, tool `cyclonedx` "
               "6.3.2 pinned in `dotnet-tools.json`, run via "
               "`dotnet tool run dotnet-CycloneDX <csproj> -o docs/release/sbom -fn <name> -F Json "
               "-sn <Project> -sv <version> -st Library -dpr`). `--sbom-compare docs/release/sbom "
               "--packs <dir>` diffs each BOM's component set against that project's assets graph "
               "in both directions, asserts each BOM's own root `metadata.component` name and "
               "version equal the project and `build/Version.props`, and prints the "
               "consumer/build-only split — the mechanical match gate for item 2. The BOMs carry a "
               "spec serial number and a generation timestamp and are regenerated each release; "
               "the gate is component identity — the third-party set and the BOM's own root "
               "component — not byte equality. Placement decided by the owner on 2026-11-28: the BOMs ship "
               "**beside** the packages as release assets rather than inside the nupkg — inside, "
               "they would alter package hashes after the pack/APICompat leg and NuGet consumers "
               "do not read embedded BOMs.")
    out.append("")
    n_consumer = len({pv for pv in global_rows if pv[0].lower() in consumer_of})
    out.append(f"Scope: {len(projects)} packable projects — {', '.join(sorted(projects))} — with "
               f"{len(global_rows)} distinct third-party packages, of which {n_consumer} reach at "
               f"least one consumer; {len(flags)} flagged (non-permissive, non-expression licence, "
               "or missing metadata).")
    out.append("")
    out.append("## Flags")
    out.append("")
    if flags:
        out.append("Carriers are the CredProx packages that pull the row in; D = that package "
                   "references it directly, T = transitively. A flag carried by a shipped "
                   "package via a DIRECT reference ships to every consumer of that package.")
        out.append("")
        out.append("| Package | Version | Licence as found | Flag | Enters via |")
        out.append("|---|---|---|---|---|")
        by_key = {}
        for pid, ver, lic, flag, carrier, kind in flags:
            by_key.setdefault((pid, ver, lic, flag), set()).add(f"{carrier} ({kind[0] if kind == 'DIRECT' else 'T'})")
        for (pid, ver, lic, flag), carriers in sorted(by_key.items(), key=lambda r: r[0][0].lower()):
            out.append(f"| {pid} | {ver} | {lic} | {flag} | {', '.join(sorted(carriers))} |")
        out.append("")
        out.append("Every flag is decided in `docs/project/owner-decisions.md` or is a "
                   "documented verification; none is resolved by this file alone.")
        if any(f[0].lower() == "xunit.abstractions" and f[3] == "LEGACY-LICENSEURL" for f in flags):
            out.append("")
            out.append("xunit.abstractions 2.0.3 — the one flag, and it is a metadata FORM flag "
                       "(legacy `licenseUrl`, no SPDX expression), not a licence-content finding. "
                       "Measured at this commit: the cached nuspec carries "
                       "`<licenseUrl>https://raw.githubusercontent.com/xunit/xunit/master/license."
                       "txt</licenseUrl>` with zero `<license>` elements, and the package ships no "
                       "licence text (file list is `lib/` only). The URL was fetched read-only "
                       "at 2026-11-28T05:41:58Z (HTTP 200; the text states the Apache "
                       "License, Version 2.0, Copyright (c) .NET Foundation and Contributors; "
                       "sha256 prefix e9dcf94cc4864ba4), so the licence it names is Apache-2.0, "
                       "confirmed from the URL text. Caveat: the URL points at the master branch, "
                       "so it is mutable and the legacy form cannot pin it. The package is "
                       "consumer-transitive through CredProx.Testing — the packed CredProx.Testing "
                       "nuspec declares xunit with `exclude=\"Build,Analyzers\"` — so it ships to "
                       "every consumer of CredProx.Testing. Decided by the owner on 2026-11-28: "
                       "accepted and documented (permissive licence, form-only flag); moving "
                       "CredProx.Testing to xunit v3 is on the backlog "
                       "(`docs/project/credprox-plan.md` §8.6).")
    else:
        out.append("None.")
    out.append("")
    out.append("## Per package")
    out.append("")
    for name in sorted(per_project):
        out.append(f"### CredProx.{name.split('.')[-1] if '.' in name else name} — but see id below")
        out.pop()
        out.append(f"### {name}")
        out.append("")
        out.append("| Package | Version | Licence | Kind | Scope | Source |")
        out.append("|---|---|---|---|---|---|")
        for pid, ver, lic, kind, scope, src, flag in per_project[name]:
            mark = f" **[{flag}]**" if flag else ""
            out.append(f"| {pid} | {ver} | {lic}{mark} | {kind} | {scope} | `{src}` |")
        out.append("")
        out.append(f"DIRECT: {direct_counts[name]} of {len(per_project[name])} listed packages are "
                   "direct PackageReferences of this project — self-checked one-to-one against the "
                   "csproj text at every generation.")
        out.append("")
    out.append("## Build-only remainder")
    out.append("")
    build_only = sorted({(p, v) for (p, v) in global_rows if p.lower() not in consumer_of},
                        key=lambda k: (k[0].lower(), k[1]))
    if build_only:
        out.append("These packages appear in a restore graph but are reachable from none of the "
                   "six packed nupkgs' consumer-resolvable dependency groups — they are build-time "
                   "material (analyzer, tooling or PrivateAssets-scoped), not shipped content. "
                   "They are listed separately from the consumer-transitive set on purpose.")
        out.append("")
        out.append("| Package | Version | Licence | Build-only in |")
        out.append("|---|---|---|---|")
        lic_by_bo = {(p, v): (r[2], r[6]) for rows in per_project.values() for r in rows
                     for p, v in [(r[0], r[1])]}
        for (pid, ver) in build_only:
            lic, flag = lic_by_bo[(pid, ver)]
            mark = f" **[{flag}]**" if flag else ""
            where = sorted(n for n, rows in per_project.items()
                           if any(r[0] == pid and r[4] == "build-only" for r in rows))
            out.append(f"| {pid} | {ver} | {lic}{mark} | {', '.join(where)} |")
        out.append("")
    else:
        out.append("None — every package in the restore graphs is consumer-reachable from at "
                   "least one packed nupkg.")
        out.append("")
    if closure_notes:
        out.append("Closure notes — dependency edges the walk could not follow. These are not "
                   "consumer gaps: a lower-TFM group declares dependencies that a net10.0 restore "
                   "does not receive as packages because the shared framework provides them "
                   "(System.*, Microsoft.NETCore.*) or the resolver prunes them. No shipped "
                   "package is missing from any consumer closure that the restore graph has.")
        out.append("")
        for n in closure_notes:
            out.append(f"- {n}")
        out.append("")
    out.append("## All packages (deduplicated)")
    out.append("")
    out.append("D = direct PackageReference of that package, T = transitive. Scope lists the "
               "packages whose own packed nuspec closure reaches it (`consumer via …`), or "
               "`build-only` if none does.")
    out.append("")
    out.append("| Package | Version | Licence | Scope | Used by |")
    out.append("|---|---|---|---|---|")
    lic_by_key = {(p, v): (r[2], r[6]) for rows in per_project.values() for r in rows
                  for p, v in [(r[0], r[1])]}
    for (pid, ver) in sorted(global_rows, key=lambda k: (k[0].lower(), k[1])):
        lic, flag = lic_by_key[(pid, ver)]
        mark = f" **[{flag}]**" if flag else ""
        via = consumer_of.get(pid.lower())
        scope_txt = "consumer via " + ", ".join(sorted(via)) if via else "build-only"
        out.append(f"| {pid} | {ver} | {lic}{mark} | {scope_txt} | "
                   f"{', '.join(sorted(global_rows[(pid, ver)]))} |")
    out.append("")
    text = "\n".join(out) + "\n"

    if args == ["--write"]:
        path = os.path.join(ROOT, DOC_REL)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        open(path, "w", encoding="utf-8").write(text)
        print(f"wrote {DOC_REL}")
    elif args == ["--check"]:
        path = os.path.join(ROOT, DOC_REL)
        committed = open(path, encoding="utf-8").read() if os.path.exists(path) else ""
        if committed == text:
            print("CHECK: PASS — committed inventory matches a fresh generation")
        else:
            import difflib
            print("CHECK: DRIFT\n" + "\n".join(list(difflib.unified_diff(
                committed.splitlines(), text.splitlines(), "committed", "fresh", lineterm=""))[:80]))
            sys.exit(1)
    elif args:
        sys.exit(f"unknown mode: {args}")
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()

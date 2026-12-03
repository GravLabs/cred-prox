# Versioning and support policy

M56 slice 6, item 4. **The owner adopted every recommendation in this file on
2026-11-28** (entry 5 in `docs/release/owner-decisions.md`). Each section names the
committed text whose content the recommendation builds on, so the chain ends at a
source, not at an assertion.

## What 0.x means here

- The public API is **experimental**. Surfaces that are expected to move carry
  `[Experimental("CREDPROX001")]`; consumers are expected to suppress exactly
  `CREDPROX001` where they must, and never blanket-suppress
  (`docs/consumer-compatibility.md`, § Consumer-visible API notes).
- **Breaking changes are allowed in minor versions** while the major is 0. Every
  minor that breaks anything ships with (a) a CHANGELOG entry naming the break and
  (b) a per-version section in `docs/upgrading.md` with the migration steps — the
  two reshapes so far (0.11→0.12, 0.14→0.15) are the existing pattern.
- Patch versions carry fixes only: no API shape change, no behaviour change
  consumers must code around.
- One version source: `build/Version.props` holds the single repo version (imported
  by `Directory.Build.props`), so all six packages move together on one number;
  `Directory.Packages.props` pins the five CredProx cross-package references at that
  same value so the workspace resolves the matching set.

**Recommendation (adopted by the owner, 2026-11-28):** keep this stance through 0.x,
including 0.16.0 (renumbered from 0.15.3 on 2026-12-01 by entry 8 of
`docs/release/owner-decisions.md`) and 0.17.0 (a minor, because it adds public API: the
opt-in caller key from a query parameter; owner approval 2026-12-02).

## Which versions get fixes

**Recommendation (adopted by the owner, 2026-11-28):** the latest release only. Fixes
land on `main` and
ship in the next release; there are no backport branches and older minors get an
upgrade, not a patch. This is exactly what `SECURITY.md` § Supported versions already
states, so licence, security and general fixes follow one window instead of three.

*If the owner decides otherwise:* promising fixes for the last N minors means
backport branches and a per-branch CI matrix — a standing cost for a project this
size, and it would make the SECURITY.md table stricter than what general fixes
actually get, which is worse than being honest about one window.

## How security fixes are reported and shipped

Reporting is already public in `SECURITY.md`: a GitHub issue titled with a `SECURITY:`
prefix, no real secrets in any report, and a coordinated disclosure timeline on
request even without a formal embargo process. What counts as a vulnerability is
enumerated there (secret scoping, non-leakage, caller authentication, destination
allow-lists, header hygiene, cache isolation).

**Recommendation (adopted by the owner, 2026-11-28):** security fixes ship through the
same one-window
policy as everything else (latest release, forward-only), with an expedited patch
release when a reported issue is exploitable in a default configuration — no
guaranteed hours named, since naming one is an owner decision, not an engineering default.
Dependency vulnerabilities stay out of scope per `SECURITY.md` and ride normal
servicing.

## Deprecation and unlisting

On nuget.org a published version is **permanent**: versions cannot be deleted, only
unlisted, and unlisting hides a package from search while existing consumers keep
resolving it (`PUBLISHING.md`, § The nuget.org route: "forward-bump only").

**Recommendation (adopted by the owner, 2026-11-28):** adopt exactly that as policy — a
bad version is
unlisted and, when consumers should move, deprecated pointing at the replacement;
never claim deletion; never re-release over a burned number. Boundary named: the
nuget.org deprecation mechanics (how and where a version is marked deprecated) are
described in `PUBLISHING.md` but were not exercised offline during the 0.15.3
release preparation (2026-11-28) — an owner-check item at the go/no-go.

## What 1.0 changes

- The SemVer contract tightens: breaking changes move to major versions only;
  minors stay backward-compatible additions.
- `[Experimental(CREDPROX001)]` surfaces either graduate (the attribute comes off)
  or stay explicitly experimental — the mechanism itself stays either way, and a
  surface that is still experimental after 1.0 must say so with the stamp.
- Author signing is revisited as a publisher-identity decision, not silently:
  `docs/release/owner-decisions.md` entry 3 already prices it.
- Framework support policy stays whatever `docs/consumer-compatibility.md`
  § Framework support measured true at the 1.0 commit — 1.0 does not widen it by
  itself.

**Recommendation (adopted by the owner, 2026-11-28):** 1.0 remains an owner go/no-go
moment (API audit +
the signing decision + a support-window re-check), with no calendar attached.

## Where the decisions live

Every owner call this file depends on — the 0.x breaking-change stance, the
one-window support promise, the expedited-security path, and the unlist-and-deprecate
rule — is carried as entry 5 of `docs/release/owner-decisions.md`, with the same
three fields as the other entries.

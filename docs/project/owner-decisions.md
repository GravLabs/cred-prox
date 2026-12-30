# Owner decisions — 0.16.0 release hygiene

M56 slice 6, item 7. The one place every decision that belongs to the owner lives.
Entries 1 to 7 were decided by the owner on 2026-11-28 and entry 8 on 2026-12-01; each
now opens with the decision. Nothing here is bought or configured. Each
entry carries three fields — the recommendation, the committed section whose text
states the measured result (where a raw leg exists its bare name is given; raw logs
are held outside the tree), and what changes if the owner decides the other way.
The go/no-go report draws from this file.

## 1. xunit.abstractions 2.0.3 licence form (LEGACY-LICENSEURL) — decided 2026-11-28

**Decision (owner, 2026-11-28):** accepted and documented. Moving `CredProx.Testing`
to xunit v3 is on the backlog (`docs/credprox-plan.md` §8.6).

**Recommendation:** accept and document — it is a metadata-form flag (legacy
`licenseUrl`, no SPDX expression), not a licence-content finding; the licence named
is the permissive Apache-2.0.

**Evidence:** `docs/release/third-party-licences.md`, § Flags — the table row and the
measurement paragraph beneath it state, from the cached nuspec and the package file
list, that 2.0.3 carries zero `<license>` elements and ships no licence text, that
the URL is a mutable master-branch URL the legacy form cannot pin, that a read-only
fetch of it (2026-11-28T05:41:58Z, HTTP 200) states Apache-2.0, and that the package
is consumer-transitive inside the shipped CredProx.Testing — the measured parent
chain is CredProx.Testing → xunit → xunit.core → xunit.extensibility.core →
xunit.abstractions (xunit.abstractions' only parent is xunit.extensibility.core).

**If the owner decides otherwise:** requiring a pinned licence instead means the
legacy form cannot satisfy it at all — the only real alternatives are waiting for an
upstream release that ships an SPDX expression, or shipping CredProx.Testing without
the xunit lineage, which is a packaging change beyond 0.16.0. A third alternative,
verified 2026-11-28 from the nuget.org flat-container nuspecs (fetched read-only on
2026-11-28 and confirmed by an independent fetch of the same files at about the same
time):
the xunit.v3 line (checked at 4.0.3) drops the v2 extensibility lineage entirely —
a full read-only closure walk over the flat-container nuspecs opened every package
reachable from xunit.v3 4.0.3 and read its declared dependency list across all TFM
groups; two independent read-only walks each reached 110 nodes with zero fetch
failures and zero declarations of xunit.abstractions. The v2 package that carries
the abstraction in our graph (xunit.extensibility.core) does not appear in the v3
closure at all. Method limit stated with the result: floating
version specs were resolved at their declared floor, so the measurement reads *no
node at the declared floors declares xunit.abstractions*; the xunit.v3 line itself
is exact-pinned at [4.0.3], so the xunit side carries no such caveat. One instrument fault is
named deliberately: the flat container serves the *unversioned* `<id>.nuspec`, and a
request shaped `<id>.<version>.nuspec` answers 404 — the first check, made during
the offline 0.15.3 release preparation (2026-11-28), used that wrong path shape and
briefly read the endpoint as unreachable, which was the instrument, not the feed.
Moving CredProx.Testing to xunit v3 would remove the flag at the cost of a
breaking change for every consumer still on xunit 2 — a packaging decision for a
later minor, not for 0.16.0.

## 2. SBOM placement — decided 2026-11-28

**Decision (owner, 2026-11-28):** as recommended: the BOMs ship beside the packages as
release assets.

**Recommendation:** ship the six CycloneDX BOMs **beside** the packages as release
assets, not inside the nupkg.

**Evidence:** `docs/release/third-party-licences.md` :18 — the SBOM paragraph states
the tool pin (`cyclonedx` 6.3.2 in `dotnet-tools.json`), the BOM location
(`docs/release/sbom/`), the mechanical match gate (`--sbom-compare` in
`build/third-party-licences.py`, component identity in both directions: the
third-party set and the BOM's own root component at the repo version, not byte
equality), and the placement reason: embedded BOMs would alter package hashes after
the pack/APICompat leg and NuGet consumers do not read embedded BOMs. Raw legs
s6-sbom, s6-xcmp, s6-consumer are held outside the tree.

**If the owner decides otherwise:** embedding mutates the packed bytes after the
pack-time gates have run (the same ordering fact as signing, see entry 3), so every
published hash would have to move after the embed step — for a consumer benefit that
measures zero on the default NuGet path.

## 3. Package signing for 0.16.0 — decided 2026-11-28

**Decision (owner, 2026-11-28):** nuget.org repository signing only for 0.16.0. Author
code-signing is on the backlog (`docs/credprox-plan.md` §8.6).

**Recommendation:** repository signing only for 0.16.0 (free, feed provenance, no
action by us); author signing revisited at 1.0; no certificate purchase now.

**Evidence:** `docs/release/signing-and-provenance.md` — Recommendation section
(repository-only for 0.x; author signing costs an owner-bought CA-issued OV/EV
certificate or a managed-signing account, a key-custody story, and an RFC 3161
timestamp service) and the offline verification record (sign exits 0 and changes the
package bytes; `dotnet nuget verify` fails the synthetic chain with NU3018+NU3042;
pinning the certificate fingerprint still exits 1; the unsigned control fails with
NU3004; `verify` offers no trust-root flag). Raw leg s6-sign is held outside the
tree; the before/after hash values of that synthetic local package live only there
on purpose — they are package-instance values, not release artifacts.

**If the owner decides otherwise:** author signing now means the purchase and the key
custody decision above — and only then does a consumer `dotnet nuget verify` pass:
the offline failures are the trust boundary itself, not a flag to set around.
GitHub attestations are the third variant: free, but only meaningful if release
artifacts land on GitHub and consumers run the attestation CLI.

## 4. The five unverified signing/provenance boundaries — decided 2026-11-28

**Decision (owner, 2026-11-28):** as recommended: all five are owner checks at the
go/no-go, and none is claimed as verified.

**Recommendation:** carry all five as owner-check items at the go/no-go; ship no
claim about them as verified.

**Evidence:** `docs/release/signing-and-provenance.md`, § Unverified residue —
exactly five bullets: nuget.org repository-signing policy wording; a *passing*
`dotnet nuget verify` (needs a CA-issued certificate); RFC 3161 timestamping;
repository counter-signature validation end-to-end; attestation consumer UX. Each
is a deliberate boundary of the offline 0.15.3 release preparation (2026-11-28),
not an oversight.

**If the owner decides otherwise:** closing all five before the go/no-go needs
network legs and collapses into entry 3's purchase decision (a passing verify is
unreachable without a CA-issued certificate); closing only the policy-wording item
needs one read-only fetch and can be done any time the owner is in the loop.

## 5. Versioning promise and support window — decided 2026-11-28

**Decision (owner, 2026-11-28):** as recommended.

**Recommendation:** keep the documented pre-1.0 stance through 0.x including 0.16.0 —
breaking changes allowed in minor versions when each carries a CHANGELOG entry and a
per-version `docs/upgrading.md` migration section; fixes go to the latest release
only, forward-only, no backport branches; security fixes follow the same single
window `SECURITY.md` already states, with expedited patch releases for exploitable
default-configuration issues but no named hours; a bad published version is unlisted
and deprecated toward a replacement, never deleted (versions on nuget.org are
permanent).

**Evidence:** `docs/release/versioning-and-support.md` carries each section with its
recommendation and the committed text it builds on — the `[Experimental(CREDPROX001)]`
rule and no-blanket-suppress instruction in `docs/consumer-compatibility.md`
(§ Consumer-visible API notes), the existing per-version migration pattern in
`docs/upgrading.md` (0.11→0.12 and 0.14→0.15 are the two reshapes), the one-window
supported-versions table in `SECURITY.md`, and the unlist-and-deprecate-only rule in
`PUBLISHING.md` (§ The nuget.org route: "forward-bump only"). One boundary is named,
not verified: the nuget.org deprecation mechanics (where and how a version gets
marked deprecated) are described in `PUBLISHING.md` but were never exercised during
the offline 0.15.3 release preparation (2026-11-28) — an owner-check item at the
go/no-go, in the same spirit as entry 4.

**If the owner decides otherwise:** supporting the last N minors means backport
branches and a per-branch CI matrix, and makes `SECURITY.md`'s table stricter than
what general fixes actually receive — a worse promise than one honest window;
promising 0.x API stability contradicts the experimental model the consumer docs
already teach; and promising deletion of a burned version is impossible on
nuget.org regardless of intent.

## 6. Debugger stepping on the shipped symbol packages — decided 2026-11-28

**Decision (owner, 2026-11-28):** as recommended: symbols ship as built; the public
symbol-server download and the SourceLink fetch stay release-day checks.

**Recommendation:** ship the symbols as built; carry "a developer debugger
resolves the shipped snupkg from the public symbol server" as an owner-check
item at the go/no-go, and ship no claim about the published path as verified.

**Evidence:** `PUBLISHING.md` § Publish steps, symbol sanity check, states what the pack-time
loop proves (SourceLink URL present, `/_/` path mapping, no machine-home shape,
no internal reference id in packaged XML docs). Runtime resolution was measured
offline on a minidump of a sample consuming the local-feed packages: with the
pdbs extracted from the same build's snupkg laid out flat, the analyzer renders
the library frame with a `/_/src/...` path and a line number; the same store in
a nested package layout resolves nothing, so a flat directory is the form an
external symbol cache must be given. Two boundaries stay unmeasured offline:
the symbol download from the public server, and the SourceLink fetch at
commits that are not public yet. The raw legs s6-symcons-* are held outside
the tree.

**If the owner decides otherwise:** a debugger stepping into CredProx source
over the public symbol server needs the published feed — a release-day owner
check on published bytes, not a leg the offline 0.15.3 release preparation can
run.

## 7. The shipped 0.14.0/0.15.0 XML reference-id residue — decided 2026-11-28

**Decision (owner, 2026-11-28):** no republish.

**Recommendation:** no republish. The 0.14.0 and 0.15.0 packages are on the
project's own package feed, not on nuget.org (`PUBLISHING.md` :5, :31, :39); the id is an
opaque internal
reference, not a secret, and consumers may already pin those versions, so the
bytes stay as published. Record the residue in the CHANGELOG Known issues entry; the
packaged-XML scans committed with the offline 0.15.3 release
preparation (2026-11-28) prevent repeats.

**Evidence:** `PUBLISHING.md` § Publish steps, symbol sanity check, and the CI symbols step
in `.github/workflows/ci.yml` — both scan packaged XML docs for the internal
reference-id shape alongside the four symbol checks; the CHANGELOG entry names
the affected published versions. The raw legs s6-nano-1 and
s6-f9w-1 are held outside the tree and carry the per-package measured witnesses.

**If the owner decides otherwise:** the project's own feed could take a delete
and re-push of `0.14.0`/`0.15.0`, but any consumer that already restored those
versions keeps the old bytes in its cache, and replacing published bytes under the
same version contradicts the never-delete stance in entry 5. The prevention scan,
not a republish, is the remedy.

## 8. The release number: 0.16.0 rather than 0.15.3 — decided 2026-12-01

**Decision (owner, 2026-12-01):** as recommended: the release is 0.16.0, with a
0.15 → 0.16 section in `docs/upgrading.md`.

**Recommendation:** publish the next release as **0.16.0**, and give `docs/upgrading.md` a
0.15 → 0.16 section.

**Evidence:** `docs/release/versioning-and-support.md` :18-19, decided under entry 5, says
patch versions carry fixes only: no API shape change and no behaviour change consumers
must code around. The `[Unreleased]` CHANGELOG section breaks that rule on both counts.

New public surface under `### Added`:
- the reported-token ceiling, with `IUsageReader.RejectedReportedFields`;
- `TokenCacheOptions.MaxTrackedKeys`;
- the new `CallerRegistry` constructor and `GetTokenClientIds`.

Behaviour a consumer can meet at startup or on the wire:
- an operations section with no settings under it now refuses startup;
- a path carrying a matrix-parameter dot segment (`..;x`) is now refused;
- a cluster whose connection cannot be loaded now fails closed instead of running without
  its client certificate;
- the completeness hold now holds a reload back.

Every one of these is a fix or a safer default, and APICompat stays green against the
published 0.15.1 surface: nothing is removed, and the one removed constructor stays as an
obsolete overload. Still, a consumer whose configuration starts on 0.15.2 can fail to
start on this release, and that is the shape the policy reserves for a minor.

**If the owner decides otherwise:** shipping as 0.15.3 publishes a patch that can stop a
working configuration from starting. That contradicts the first published statement of
the versioning promise, on the first nuget.org release. The cost of 0.16.0 is mechanical:
the version line in `build/Version.props`, the release-hygiene docs that name 0.15.3, and
one `docs/upgrading.md` section.

## Extending this file

A new owner decision lands here, on the same three-field shape, the moment it is
identified, and reads pending until the owner decides it.

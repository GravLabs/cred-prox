# Package signing and provenance — recommendation and verification record

M56 slice 6, item 3. The owner decided on 2026-11-28 (entries 3 and 4 in
`docs/release/owner-decisions.md`): **repository signing only for 0.16.0**, with
author code-signing on the backlog. Nothing was bought, created for real, or published in producing this
file. The only key material that exists is a synthetic self-signed test
certificate, described by existence only.

## What each option proves, and what it costs

1. **Repository signing only (nuget.org's own counter-signature).** Nuget.org
   repository-signs every package it hosts; this requires no action and no
   certificate from us. It proves the package came *through nuget.org*, not
   that *we* published it. The plan row states this behavior; we did not fetch
   nuget.org policy text during the offline 0.15.3 release preparation (2026-11-28),
   so treat the exact current
   wording as an owner-check item at the go/no-go (see Unverified residue).
   Cost: nothing.
2. **Author signing (our own certificate).** Proves the publisher's identity at
   every consumer, forever, independent of the feed. Costs: a code-signing
   certificate must be **bought by the owner** (a CA-issued OV or EV
   code-signing certificate — typical list prices are in the low hundreds of
   dollars per year; EV historically buys faster client reputation but NuGet
   verifies both; Azure Trusted Signing is a cheaper managed alternative where
   available — all of these need an account and are therefore owner decisions,
   not engineering defaults). Operational costs: a key-protection story (the private
   key must never live as a raw file on a build box), and an RFC 3161 timestamp
   server — our offline proof leg surfaced exactly the warning for a missing
   timestamp (`NU3027`), so a real release signature without timestamping
   expires with the certificate.
3. **GitHub build provenance / attestations.** A workflow-issued attestation
   (OIDC) proves *which repo, commit and workflow built the artifact*. It is
   free and complements either signing option, but nuget.org neither displays
   nor verifies attestations: the consumer-side check is `gh attestation verify`
   against a GitHub release — a step the ordinary NuGet consumer will not take,
   and it requires the release artifacts to exist on GitHub. Value: real for
   the security-conscious minority, zero for the default consumer path.

**Recommendation (adopted by the owner, 2026-11-28):** for 0.x, ship with repository signing only
— it costs nothing and every consumer still gets feed provenance; revisit
author signing at 1.0 or when the owner wants publisher identity in the
dependency graph, and add GitHub attestations only if release artifacts land on
GitHub anyway. No certificate purchase is recommended for 0.16.0.

## What a consumer runs, and what we proved offline

Verification tooling is in the .NET 10 SDK itself. The offline proof leg
(synthetic certificate, scratch copy of a packed 0.15.3-dev package):

- `dotnet nuget sign <pkg> --certificate-path <pfx> --certificate-password …`
  succeeded (`SIGN-EXIT=0`) and **changed the package bytes** (sha256 before and
  after differ) — so in a release flow signing must come *after* pack,
  APICompat and the SBOM/scope gates, and *before* any hash list is published.
  This is the same ordering fact that argues against embedding SBOMs.
- `dotnet nuget verify <signed-pkg>` exited 1 with `NU3018` (signing certificate
  not trusted by the trust provider) and `NU3042` (root not in the SDK's
  trusted-roots bundle) — the failure is exactly the trust boundary: a
  self-signed certificate cannot produce a passing verify on any real machine,
  and the SDK has no trust-root override flag (`--certificate-fingerprint`
  pins the certificate's identity; it does **not** establish trust). A passing
  verify is therefore only reachable with a CA-issued certificate — which is
  the purchase decision above.
- `dotnet nuget verify <unsigned-pkg>` exited 1 with `NU3004` (package is not
  signed) — a verify gate in a consumer's pipeline genuinely fails on unsigned
  input; the mechanism has teeth either way.

So the consumer-facing documentation we can ship for 0.x is: verify the
repository signature with `dotnet nuget verify <pkg> --all` after download
(repository counter-signature is added by nuget.org and its validation was not
reachable offline — owner-check item), and expect author-signature trust to
appear only if the owner opts into option 2.

## Unverified residue (deliberate offline boundary)

- nuget.org repository-signing behavior and policy wording: from the plan row
  and SDK tool behavior, not fetched during the 0.15.3 release preparation
  (2026-11-28).
- A *passing* `dotnet nuget verify` (needs a CA-issued certificate).
- RFC 3161 timestamping (network service; only its absence warning was seen).
- Repository counter-signature validation end-to-end (only exists post-publish).
- Attestation consumer UX (needs artifacts on GitHub).

All five are carried in `docs/release/owner-decisions.md`, entry 4, not hidden here.

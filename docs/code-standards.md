# Code standards

These rules keep CredProx small, predictable and easy to change. Each one has a reason; when a rule and good judgment disagree, follow judgment and say why in the pull request.

Rules that the build enforces are marked **(enforced)**. The rest are checked in review.

## Comments and docs

1. **Comments explain why, in the present tense.** Say what the code guarantees and why it has to. Project history (which release changed what, which review found it) belongs in the CHANGELOG and the commit message, not in the source. *Reason:* history in comments goes stale and hides the explanation a maintainer needs.
2. **`///` docs on public members describe behaviour a user can rely on.** No internal type names, process notes or test names. ADR references go in `//` comments only. *Reason:* public docs ship to every user's IntelliSense, and they are part of the contract.
3. **Every public member has XML docs (enforced).** Missing docs are warnings, and warnings are errors.

## Structure

4. **One rule, one implementation.** Before writing a parser, guard, send helper or key list, look for an existing one. Shared internals live in the core package; Identity and Azure reuse them, and Operations stays on the public API only. *Reason:* copies drift, and in security code drift is a bug.
5. **One type per file, named after the type.** *Reason:* a type is found by its name, and a move is a one-file diff.
6. **A method that makes the same decision in several branches classifies first, then decides once.** A method past about 60 lines needs a reason. *Reason:* repeated decisions are where branches disagree.
7. **Leave justified complexity alone.** The secret scrubber's matching, the custom fixed-window limiter, the DI descriptor rewriting and the certificate-rotation stamps are complex for a reason that is written next to them. Extend them; don't rewrite them.

## Runtime behaviour

8. **Time comes from an injected `TimeProvider`.** Never `DateTime.UtcNow` or `DateTimeOffset.UtcNow`; use `Stopwatch.GetTimestamp` only for elapsed durations. *Reason:* every expiry, window and breaker is testable without waiting.
9. **Every `await` in library code uses `.ConfigureAwait(false)` (enforced: CA2007 is an error under `src/`, except the xUnit conformance suites in `CredProx.Testing`).** *Reason:* a library must not capture the host's synchronization context.
10. **Dispose what you create:** `HttpRequestMessage`, `X509Certificate2`, and streams you own. A wrapper over a stream it doesn't own says so in one line. *Reason:* leaked handles show up only under load.
11. **Fail closed.** An unresolvable reference, unknown credential or broken allow-list refuses the request; it never passes traffic through unauthenticated.

## Configuration and errors

12. **Configuration is bound one way:** typed options, `ConfigKeyValidator` for unknown keys, and an `IValidateOptions<T>` that collects every failure into one `OptionsValidationException`. No hand-rolled key lists, and no throwing on the first error in new code. *Reason:* a user fixing a config wants every problem at once, worded the same way everywhere.
13. **Refusals go through `CredProxProblemResponses` or `state.AbortAsync`,** with stable `credprox.*` codes and static titles. *Reason:* problem codes are public contract; callers branch on them.
14. **Messages, logs and audit records never contain values**, only names and references. For a third-party exception, log its type, not its message. "Warn once per key" goes through the shared once-gate. *Reason:* a secret in a log is a breach; the security suite checks for it.

## Public API

15. **Public entry points guard their arguments** with `ArgumentNullException.ThrowIfNull` or `ArgumentException.ThrowIfNullOrEmpty`.
16. **Public API changes are additive** within a minor version: a new overload, never a new optional parameter on an existing method. API that is still settling carries `[Experimental("CREDPROX001")]`. APICompat checks every pull request against the last published version. *Reason:* adding an optional parameter breaks binary compatibility for compiled callers.
17. **Prefer `internal`.** A type becomes public only when a host or a package author needs it. *Reason:* every public type is a promise.
18. **Before 1.0, a breaking change is made cleanly and documented; the code carries no compatibility shims for earlier versions.** No `[Obsolete]` overload kept for old callers, no refusal, hint or lookup table for a removed key, preset or mode, no alias. A breaking change is written up in the CHANGELOG and docs/upgrading.md, and that is all. *Reason:* nobody was using the library yet, and code that maintains things never used is code that never gets deleted.

## Not enforced by an analyzer, and why

- **The `TimeProvider` rule (8):** a banned-API analyzer would add a package dependency to every project for a rule that review catches. The library code has no direct clock reads today.
- **One type per file (5):** the SDK has no analyzer for it.

# ADR-0010: The completeness hold — CredProx detects incomplete configuration and holds its last good state

Date: 2026-11-27. Status: accepted (lead ruling 2026-11-27 18:03Z, with the 18:03Z
additions; extended by the 19:03Z/19:04Z rulings the same day so the hold also covers the
YARP route table, and by the 19:28Z ruling after the d6 re-run moved the route-table witness
to hold inception with a release line — see the last Decision block and the caveats below).
Milestone: M56 slice 4b.

## Context

A JSON config file that fails to parse clears that provider's data, calls its
`OnLoadException` hook, and rethrows — the failed reload fires no change signal of its own,
so the previous registries and secret snapshot stay paired and minting lives (the defect
fixed earlier in this slice). The hole is the *next* signal: while the file stays broken,
any other provider's successful reload — the Azure Key Vault `ReloadInterval` poll tick is
the production shape — fires the root reload token. CredProx then rebinds every registry
against the configuration missing that whole file and, where the remainder still validates,
REPLACES the registries: every credential defined in the broken file is silently dropped and
its `secret:` references resolve to null. One bad save plus one poll tick takes down that
file's minting, with no error logged. The d6 re-drill reproduced the caller-facing failure
live, and a characterization cell reproduced it in-process.

## Decision

CredProx detects an incomplete configuration itself and holds its last good state until it
is complete again (`ConfigurationCompleteness`, internal):

- At first use (registries built, so after the host is built) CredProx walks the
  `IConfigurationRoot`'s providers, recursing into `ChainedConfigurationProvider` roots,
  and chains an observer onto each `FileConfigurationSource.OnLoadException` — keeping and
  calling any handler the host already set, attaching each observer once, and re-walking on
  every root change so files added after `AddCredProx` are covered too. The observer never
  sets `Ignore`: if the host's own handler sets it, that is the host's call and CredProx
  steps back from the hold for that failure.
- A load failure marks that provider incomplete, records the provider's OWN reload token at
  that moment, and logs one Error naming the file and the error type.
- While any provider is incomplete, every registry rebind is skipped and the secret
  snapshot does not advance — the previous registries and the secrets they resolve keep
  serving. The hold is announced once at Warning per episode, not once per token.
- A provider is complete again only when its own recorded token has changed — its reload
  callback runs only after a successful load. Recovery is checked lazily, at each rebind
  entry and at each root change, because change callbacks run in reverse registration
  order and the rebind attempt may be the first callback on the token that carries the
  recovery. The last recovery logs one Information line; rebinds and recapture then resume
  normally.
- A configuration that is not a root cannot surface a file provider's load failure; the
  hold is inactive there and logs one Information line saying so, rather than silently
  pretending to watch.
- Non-file providers are out of scope: their failure modes keep their data (the Key Vault
  provider serves last-polled values through a failed poll), so there is nothing to hold.

This needs a `PackageReference` to `Microsoft.Extensions.Configuration.FileExtensions` in
the core package — justified by correctness, not visibility: every host that uses
`AddJsonFile` already carries it. It is disclosed as a new package dependency.

The 19:03Z ruling extends the hold to the YARP route table, which the same failed load gutted
in the documented shape (the d6 re-drill: 8020/14229 caller failures while the CredProx hold
itself worked — requests died at endpoint routing before any authentication, with nothing
logged). `AddCredProx(IReverseProxyBuilder)` decorates every `IProxyConfigProvider` registered
up to that point (the documented chain calls `LoadFromConfig` first, so its provider is
covered): while the completeness tracker reports an incomplete configuration, `GetConfig()`
serves the last configuration seen while the configuration was complete, and the change token
handed to YARP does not fire for rebuilds made while incomplete; on recovery the token fires
exactly once and YARP reloads the current, complete configuration, so route edits made in the
fix land with it. Recovery is checked with the same lazy, order-independent test as the hold
itself, never by callback order. The wrapped token surface is `IProxyConfig.ChangeToken` — the
only token YARP 2.3.0 watches (its own provider and config controller are internal, so the
decoration happens at the DI registration: each original descriptor is re-registered under its
own implementation type and handed to the wrapper). An initial load is never held — with no
complete snapshot there is nothing to hold, and startup must not fail because of this class —
and with no file-backed secret source, or with every file healthy, every call is plain
pass-through. The hold on the route table announces itself on the wrapper's own category with
two Information lines per episode — one at hold inception naming the held route count, one
when the derived token fires on recovery — separate from the hold's Warning, not folded into
it. Placement is not cosmetic: at the first cut the announcement sat on the `GetConfig()`
pull path, and the d6 re-run logged it zero times in a full drill episode — while the hold is
up the watched token never fires, so nothing in production ever pulls — and the unit cells
passed only because a test pulling directly was the only reader. The 19:28Z ruling moved it
to hold inception (the callback that raises the hold itself) and put the release line at the
single token-fire choke point, which keeps it order-independent between the two recovery
subscriptions that race on healing. `YarpRouteTableCompletenessHoldTests` cell (g) drives the
real hosted path (hosted YARP watcher, no direct pull in the test) and asserts one occurrence
of each line per episode. A provider registered after `AddCredProx` cannot be wrapped; the
startup validator names it in one Warning as unprotected.

## Rejected

- **Merge semantics on secrets** (overlay the new configuration onto the last complete
  one): cannot fix this, because it is not only the secrets that are lost — the registry
  itself is rebuilt from the partial configuration and gutted. Merging would still leave
  every non-secret value from the broken file (credential definitions, cluster entries)
  missing from the rebind input.
- **The host recipe** (document a per-host `OnLoadException` subscriber; the README
  section added in slice 4): superseded. It makes correctness depend on operator
  diligence; the library can and now does detect the condition itself. The recipe also
  only logged — it did not hold — so it never fixed the gutting, only narrated it. The
  README section now describes what the library does; the host-handler shape stays valid
  and the handler's `Ignore = true` negative control stays tested.
- **Per-registry capture** (each registry snapshots its own inputs at its own rebind):
  rejected with the earlier 17:53Z ruling for the secret snapshot for the same reason —
  there is no signal that tells a registry "this load was complete", and five independent
  captures would disagree about what "last good" means exactly when the configuration is
  partial. One observer, one verdict, shared.
- **Walking only at registration, once**: `WebApplicationBuilder.Configuration` is a
  `ConfigurationManager`, and hosts can call `AddJsonFile` after `AddCredProx`; a one-time
  walk would never see those files. Re-walking at each root change, attaching each
  observer once, costs one set membership check per provider per reload.
- **Setting `Ignore = true`** to keep the file's data by swallowing the exception: rejected
  in the 16:11Z ruling and unchanged — it would fire the change token against a
  configuration that still has the stale file's data next to unrelated changes, presenting
  a torn mix as a complete load, and the negative control shows the gutted rebind it
  enables.
- **Validation as the route-table hold** (an `IConfigValidator` that refuses a gutted route
  table): ruled conditional on a RED cell and rejected by that cell's result — YARP 2.3.0 runs
  validators per item, and a table whose `Routes` and `Clusters` lists are empty validates
  vacuously, so the gutted load is accepted and served. Cell (a) built exactly the drill
  shape — every route and cluster in the broken file, none elsewhere — and the gutted reload
  passed validation with nothing to validate. A validator cannot reject an empty table; only
  decorating the provider can hold it. The shipped seam is therefore the provider wrapper
  (`CompletenessHeldProxyConfigProvider` decorating each `IProxyConfigProvider` present at
  `AddCredProx`), the ruled 19:04Z fallback shape, pre-authorized, with the late-registered
  provider detected and warned at startup.

## Consequences

- A bad save now produces a visible operator line (Error) at the moment it happens, a
  one-shot Warning naming the hold, a one-shot Information when the file recovers, and —
  when the proxy configuration is wrapped — two route-table Information lines from the
  wrapper naming the held route count at inception and the release on recovery, closing the
  "malformed config save is operator-silent" slice-4 finding end to end.
- During a hold the process serves stale registries and stale config secrets on purpose:
  rotation through a file that will not parse is deferred until it parses. This is the
  same last-good rule every other failed-rebind path already applies, now applied to the
  whole file instead of only to entries that individually fail to bind.
- The walk reaches providers present when the registries are first built and any provider
  added through later root changes. A load failure that happens BEFORE the first walk (the
  file was already broken at startup) is not retroactively observed — startup binds what it
  is given, as before; the observer covers every reload from registration on.
- Hosts whose shape puts file providers behind something the walk does not understand would
  see the hold silently not cover them; the walk recurses through chained roots (the known
  indirection) and the stop condition is explicit in the ruling — an unknown host shape is
  escalated, not assumed.
- `CallerRegistryProvider`'s held triggers skip its attempt-stamp bookkeeping, so the
  recovery trigger still presents a fresh signal and rebinds; its two-watch host shape is
  unchanged.
- **The hold protects what CredProx reads, not everything that reads the file.** From this
  extension that covers CredProx's registries, its secret snapshot and the YARP route table of
  every provider `AddCredProx` wrapped. It does NOT cover other consumers of the same
  configuration: the host's own `IOptionsMonitor` bindings and any other library reading that
  file still rebind from the data the failed load cleared, and lose that file's settings until
  it loads cleanly again. Keep host settings that must survive a broken file out of that file,
  or apply this same hold pattern to those consumers.
- While a route table is held, route and cluster edits made to the broken file after it broke
  land only at recovery (the single reload), exactly like registry edits during a hold.
- A host that replaces `ISecretSource` with a source not backed by configuration takes only
  the secret part out of the hold: the registry and route-table parts watch the configuration
  files themselves and stay active. A startup Information line names the source type and which
  parts apply — the same announce-an-inactive-part shape as the non-configuration-root line,
  so an inactive part is never assumed active.

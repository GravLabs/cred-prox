# OpenAI chat gateway (static bearer + usage metering)

Callers reach CredProx with their own caller key; CredProx adds the provider key as
`Authorization: Bearer <key>` on the forwarded request. The provider key lives only in a
CredProx secret slot, the caller key is the only front door, and every model call is
metered: token counts read back from the response's `usage` block are attributed to the
caller.

## What it shows

- **`StaticKey` bearer injection**: `Location: Header`, `Name: Authorization`,
  `Prefix: "Bearer "` — the provider key rides the upstream leg only. A caller-side
  bearer is dropped at the gate; the stand-in's key gate would refuse if both arrived.
- **Per-caller operations**: `Operations` names methods and paths — the configured caller
  may list models and run chat completions; anything else is refused before the
  provider is touched.
- **Usage metering**: the route opts into the `openai` usage format with
  `CredProx.Metering.Usage` and the host chains `.AddOperations()`; the meter reads
  `credprox.usage.input_tokens` / `credprox.usage.output_tokens` per caller, and
  `Metrics:Console` exports to stdout so an offline run needs no collector.
- **The meter reads the wire**: a doctored stream with the `usage` event stripped still
  answers 200 while the token meters stay at zero — the counters follow the provider's
  reply, not the request.

## Run it

The offline shape needs no OpenAI account and makes no billable call:

```bash
cd samples/OpenAI
./smoke.sh        # offline cells: the OpenAI sample cells + the shared stamp cell
```

The stand-in (`StubApi/`) answers only to a planted provider key, serves `/v1/models` and
`/v1/chat/completions` (a `usage` block, and an SSE variant with usage before `[DONE]`),
echoes the bearer it saw verbatim when hand-armed with `Stub:Doctor=echo-key` (the
`Bearer [redacted]` a caller sees is CredProx's own response scrub, not the stand-in's),
and counts calls on `/__calls`. The
planted key is a fixture value, never a real key. The live cells live in
`tests/CredProx.LiveTests` (`OpenAILiveTests`): free calls plus a billable chat cell that
runs only when the central live env file arms it; the live-acceptance slots in
`docs/vendors/openai.md` stay empty until a live run is recorded.

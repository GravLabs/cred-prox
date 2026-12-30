# OpenAI: a static provider key and usage metering

Callers reach CredProx with their own caller key; CredProx adds the provider key as
`Authorization: Bearer <key>` on the forwarded request. The provider key lives only in a
CredProx secret slot, the caller key is the only front door, and every model call is
metered: token counts read back from the response's `usage` block are attributed to the
caller.

## What it shows

- **`StaticKey` bearer injection**: `Location: Header`, `Name: Authorization`,
  `Prefix: "Bearer "`. The provider key travels on the upstream call only. A caller's own
  bearer is dropped at the gate; the stand-in refuses a request that carries both.
- **Per-caller operations**: `Operations` names methods and paths. The configured caller
  may list models and run chat completions; anything else is refused before the provider
  is touched.
- **Usage metering**: the route opts into the `openai` usage format with
  `CredProx.Metering.Usage`, and the host chains `.AddOperations()`. The meter records
  `credprox.usage.input_tokens` and `credprox.usage.output_tokens` per caller, and
  `Metrics:Console` exports them to stdout so an offline run needs no collector.
- **The meter reads the wire**: a stream with the `usage` event stripped still answers
  200 while the token meters stay at zero. The counters follow the provider's reply, not
  the request.

## When to use it

You call the OpenAI API, or any provider that takes a static bearer key, from several apps
or agents, and you want the key in one place, a per-caller allow-list and token counts per
caller.

## Run it

The offline run needs no OpenAI account and makes no billable call:

```bash
cd samples/OpenAI
./smoke.sh        # the OpenAI sample tests and the shared stamp test
```

The stand-in (`StubApi/`) answers only to a planted provider key, serves `/v1/models` and
`/v1/chat/completions` (a `usage` block, and an SSE variant with usage before `[DONE]`), and
counts calls on `/__calls`. Started with `Stub:Doctor=echo-key` it echoes the bearer it saw;
the `Bearer [redacted]` a caller then sees is CredProx's response scrubbing. The planted key
is a fixture value, never a real key.

## Configuration

The host ships no `appsettings.json`: every CredProx key comes from the environment, laid
out exactly as the config block in [docs/vendors/openai.md](../../docs/vendors/openai.md#credprox-config).
The offline tests and a live run use the same host and differ only in the values they export.

## Production notes

- Keep the provider key in your secret store and reference it as `secret:<name>`.
- A streamed chat call is metered for tokens only when the caller sends
  `stream_options.include_usage`; CredProx never rewrites request bodies.
- Do not retry every `429`: quota and billing refusals also answer `429`. The vendor
  guide's [gotchas](../../docs/vendors/openai.md#gotchas) cover this and key revocation.

## Verify it

```bash
dotnet test tests/CredProx.SampleSmokes --filter "Sample=OpenAI|Sample=Stamp"
```

Live tests in `tests/CredProx.LiveTests` (`OpenAILiveTests`) make free calls, plus a billable
chat call only when you arm it; see [docs/live-testing.md](../../docs/live-testing.md).

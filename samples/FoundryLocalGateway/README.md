# FoundryLocalGateway: a gateway in front of a local model

A Foundry Local server runs on your own machine, and its endpoint authenticates nothing:
whatever can reach the port can spend your model, with no record of who. CredProx in front
of it is the only gate: caller API keys authenticate every request, per-caller operation
allow-lists decide what each app may call, and the OpenAI usage blocks become per-caller
token counts. Foundry Local stays bound to 127.0.0.1, so only CredProx on the same host can
reach it. The caller-facing surface is CredProx's port.

## What it shows

- **A route with no upstream credential.** The route carries no `CredProx.Credential`
  metadata, because there is nothing to attach, and startup validation accepts that: a
  missing credential key is the opt-out, not an error. The caller key is the only
  authentication on the path.
- **Caller keys and allow-lists as config.** `chat-app` may POST `/gateway/v1/chat/**` and
  nothing else; `ops-app` names no `Operations`, so it may call everything. A wrong key gets
  `401` and a right key outside the allow-list gets `403`, both before a byte reaches the
  model.
- **Per-route usage metering in the OpenAI format.** The route names
  `"CredProx.Metering.Usage": "openai"`, so the built-in readers count both answer shapes:
  the inline `usage` object on a JSON completion and the usage-only event on a stream.
- **The local server's behaviour, offline.** `StubApi/` replays what the real loopback
  server does: no authentication, the same usage rules, and a `405` for `GET /v1/models`.

## When to use it

You run models locally with Foundry Local (or another OpenAI-compatible server that has no
authentication) and several apps share it. You want to know which app called, limit what
each may call, and count tokens per app.

## Run it

Offline, with no model and no network:

```bash
cd samples/FoundryLocalGateway
./smoke.sh
```

Against a real Foundry Local: `foundrylocal serve` listens on `http://127.0.0.1:5273`, and
the shipped `appsettings.json` already points there. Start the gateway with `dotnet run`
(it listens on `http://localhost:5105`), then make a streamed call:

```bash
curl -N http://localhost:5105/gateway/v1/chat/completions \
  -H "X-CredProx-Key: credprox-demo-key-alpha" \
  -H "Content-Type: application/json" \
  -d '{"model":"qwen3-4b-generic-cpu:3","stream":true,"stream_options":{"include_usage":true},"messages":[{"role":"user","content":"hello"}]}'
```

To run the gateway by hand against the stand-in instead, start `StubApi/` (it listens on
`http://localhost:8102`) and run the gateway with `ASPNETCORE_ENVIRONMENT=Development`;
`appsettings.Development.json` points the route at the stand-in.

## Configuration

`appsettings.json` holds two callers (`chat-app` with an allow-list, `ops-app` without),
the `foundry` destination on `http://127.0.0.1:5273`, audit, and the `foundry` route with
`CredProx.Metering.Usage: openai` and no credential. The demo keys
(`credprox-demo-key-alpha` for `chat-app`, `credprox-demo-key-beta` for `ops-app`) are
throwaway and public on purpose; your real caller keys go in your secret source.

## Production notes

- Ask for `stream_options.include_usage` on streamed calls, or the token counts never
  arrive: Foundry Local sends usage on a stream only in a final usage-only event
  (`choices: []` beside `usage`), and only when the request asked for it. Without it the
  call is still metered for requests and bytes per caller, just without token counts.
  CredProx never rewrites request bodies to add it. A non-streamed answer carries the usage
  block inline.
- Keep Foundry Local bound to `127.0.0.1`. If anything else can reach its port, the gateway
  is no longer the only way in.

## Verify it

```bash
dotnet test tests/CredProx.SampleSmokes --filter "Sample=FoundryLocalGateway|Sample=Stamp"
```

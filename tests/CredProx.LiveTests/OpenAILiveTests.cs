using System.Text.Json;
using Xunit;
using Xunit.Abstractions;

namespace CredProx.LiveTests;

// The lead's openai cells, through the same harness host the offline legs prove.
// Config is the docs/vendors/openai.md block verbatim (StaticKey Bearer header), with
// only Urls and the caller harness wiring. The model-list cell is free. The chat
// cells spend credits and additionally require CREDPROX_M56_BILLABLE=1 (owner
// approval 2026-11-28, a few cents): exactly TWO billable calls happen per run — one
// tiny completion and one tiny streamed completion with include_usage whose usage the
// credprox.usage meters must record for the route. The chat model is chosen at run
// time from the free /v1/models catalog (OpenAIChatModelChoice; the first live run
// 2026-12-01 proved hard-coded ids rot — gpt-4.1-nano answered 404 deprecated), the
// chosen id is printed, and an account listing none of the preferred ids ends the
// cell without spending, its OBSERVED line naming the list and the override
// (xunit v2 has no runtime skip, so this is the skip's honest shape here).
// The approval's ceiling is three billable calls per run — the same unit the
// OBSERVED lines count; this run's two stay inside it. Each cell prints the running count
// in its OBSERVED line so the lead can confirm against the provider dashboard.
[Collection("OpenAI")]
[Trait("Layer", "Live")]
[Trait("Vendor", "openai")]
public sealed class OpenAILiveTests
{
    private readonly OpenAIFixture _fixture;
    private readonly ITestOutputHelper _output;

    public OpenAILiveTests(OpenAIFixture fixture, ITestOutputHelper output)
    {
        _fixture = fixture;
        _output = output;
    }

    // the docs block verbatim against the real endpoint; the metered variant opts the
    // route into the openai usage reader and turns on the console exporter
    internal static Dictionary<string, string> LiveHostEnv(
        string apiKey, string callerKeyHash, bool metered)
    {
        var env = new Dictionary<string, string>
        {
            ["Urls"] = OpenAIFixture.LiveHostUrl,
            ["CredProx__Destinations__openai__Template"] = "https://api.openai.com",
            ["CredProx__Credentials__openai__Type"] = "StaticKey",
            ["CredProx__Credentials__openai__Location"] = "Header",
            ["CredProx__Credentials__openai__Name"] = "Authorization",
            ["CredProx__Credentials__openai__Prefix"] = "Bearer ",
            ["CredProx__Credentials__openai__Secret"] = "secret:openai-api-key",
            ["CredProx__Secrets__openai-api-key"] = apiKey,
            ["ReverseProxy__Routes__openai__ClusterId"] = "openai",
            ["ReverseProxy__Routes__openai__Match__Path"] = "/openai/{**catch-all}",
            ["ReverseProxy__Routes__openai__Transforms__0__PathRemovePrefix"] = "/openai",
            ["ReverseProxy__Routes__openai__Metadata__CredProx.Destination"] = "openai",
            ["ReverseProxy__Routes__openai__Metadata__CredProx.Credential"] = "openai",
            ["ReverseProxy__Clusters__openai__Destinations__openai__Address"] =
                "https://api.openai.com/",
            ["CredProx__Callers__live-openai__Keys__0__KeyId"] = "live-openai-key",
            ["CredProx__Callers__live-openai__Keys__0__KeyHash"] = callerKeyHash,
            ["CredProx__Callers__live-openai__Operations__0__Route"] = "openai",
            ["CredProx__Callers__live-openai__Operations__0__Methods__0"] = "GET",
            ["CredProx__Callers__live-openai__Operations__0__Paths__0"] = "/openai/v1/models",
            ["CredProx__Callers__live-openai__Operations__1__Route"] = "openai",
            ["CredProx__Callers__live-openai__Operations__1__Methods__0"] = "POST",
            ["CredProx__Callers__live-openai__Operations__1__Paths__0"] =
                "/openai/v1/chat/completions",
        };
        if (metered)
        {
            env["ReverseProxy__Routes__openai__Metadata__CredProx.Metering.Usage"] = "openai";
            // arms the usage parse (the AiGateway appsettings' CredProx:Metering does
            // this for that sample; this host takes all config from env)
            env["CredProx__Metering__MaxUsageParseBytes"] = "1048576";
            env["Metrics__Console"] = "true";
            env["OTEL_METRIC_EXPORT_INTERVAL"] = "1000";
        }

        return env;
    }

    [OpenAILiveFact]
    public async Task ModelsList_Live_200_SecretFree()
    {
        var probe = OpenAIEnv.Probe();
        Assert.True(probe.Available, string.Join("; ", probe.Problems));
        var apiKey = probe.Values["OPENAI_API_KEY"];
        var secrets = new List<string> { apiKey };
        var caller = "live-models-" + Guid.NewGuid().ToString("N");
        var host = _fixture.StartHost(
            LiveHostEnv(apiKey, AiGatewayFixture.CallerKeyConfig(caller), metered: false),
            secrets,
            OpenAIFixture.LiveHostPort);
        try
        {
            await _fixture.WaitForHostAsync(host, OpenAIFixture.LiveHostUrl);
            using var client = OpenAIStandInTests.NewClient();
            client.BaseAddress = new Uri(OpenAIFixture.LiveHostUrl);
            var served = await OpenAIStandInTests.ModelsAsync(client, caller);
            Assert.True(
                (int)served.StatusCode == 200,
                $"live models list answered {(int)served.StatusCode}: " +
                SecretLeakScanner.Sanitize(served.Body, secrets) + "\n" +
                SecretLeakScanner.Sanitize(host.Stdout + host.Stderr, secrets));
            // parsed, never substring-matched: the real API pretty-prints
            // ("object": "list" with a space — first live run 2026-12-01), and
            // a formatting-dependent assert would fail on a correct answer
            var parsed = TryParseJson(served.Body);
            Assert.True(
                parsed is not null,
                "models body is not JSON: " +
                SecretLeakScanner.Sanitize(served.Body, secrets));
            using (parsed)
            {
                var root = parsed!.RootElement;
                Assert.True(
                    root.TryGetProperty("object", out var objectField)
                    && objectField.ValueKind == JsonValueKind.String
                    && objectField.GetString() == "list",
                    "models body carries no object=list: " +
                    SecretLeakScanner.Sanitize(served.Body, secrets));
                Assert.True(
                    root.TryGetProperty("data", out var data)
                    && data.ValueKind == JsonValueKind.Array
                    && data.GetArrayLength() > 0,
                    "models body carries no non-empty data array: " +
                    SecretLeakScanner.Sanitize(served.Body, secrets));
            }

            var log = host.Stdout + host.Stderr;
            Assert.DoesNotContain(apiKey, log, StringComparison.Ordinal);
            Assert.Empty(SecretLeakScanner.FindLeaks(log, secrets));
            _output.WriteLine("OBSERVED openai models=200 billable_calls=0");
        }
        finally
        {
            HostStops.Force(host, secrets);
        }
    }

    [OpenAIBillableLiveFact]
    public async Task ChatAndStream_Live_UsageMetersRecord_BillableCallsTwo()
    {
        var probe = OpenAIEnv.Probe();
        Assert.True(probe.Available, string.Join("; ", probe.Problems));
        var apiKey = probe.Values["OPENAI_API_KEY"];
        var secrets = new List<string> { apiKey };
        var caller = "live-billable-" + Guid.NewGuid().ToString("N");
        var host = _fixture.StartHost(
            LiveHostEnv(apiKey, AiGatewayFixture.CallerKeyConfig(caller), metered: true),
            secrets,
            OpenAIFixture.LiveHostPort);
        try
        {
            await _fixture.WaitForHostAsync(host, OpenAIFixture.LiveHostUrl);
            using var client = OpenAIStandInTests.NewClient();
            client.BaseAddress = new Uri(OpenAIFixture.LiveHostUrl);

            // the run-time chat-model choice, on the free models call (the
            // account's own catalog — a hard-coded id rotted the first run:
            // gpt-4.1-nano, 404 model_not_found, 2026-12-01). OPENAI_CHAT_MODEL
            // (the runner exports it when the central file carries one) wins
            // outright; none preferred listed skips the cell with nothing spent
            var models = await OpenAIStandInTests.ModelsAsync(client, caller);
            Assert.True(
                (int)models.StatusCode == 200,
                $"live models list answered {(int)models.StatusCode}: " +
                SecretLeakScanner.Sanitize(models.Body, secrets));
            var model = OpenAIChatModelChoice.Choose(
                models.Body, Environment.GetEnvironmentVariable("OPENAI_CHAT_MODEL"));
            if (model is null)
            {
                // the row asks for a skip here; xunit v2 cannot skip a running
                // cell (verified against the pinned packages: no Assert.Skip
                // member, and the public Xunit.Sdk.SkipException has no
                // accessible constructor — see the two probe legs in the
                // handoff). The cell therefore ENDS WITHOUT SPENDING and says
                // so in this run's own output, naming the full preference list
                // and the override — never failing the run, never picking an
                // arbitrary model; the lead's OBSERVED line carries the reason
                _output.WriteLine(
                    "OBSERVED openai chat_model=NONE billable_calls=0 "
                    + "SKIPPED billable leg: none of this cell's preferred chat "
                    + "models is on the account's /v1/models list; preference: "
                    + string.Join(", ", OpenAIChatModelChoice.Preference)
                    + " — set OPENAI_CHAT_MODEL in the central live file to "
                    + "name one explicitly; nothing was spent");
                return;
            }

            _output.WriteLine($"OBSERVED openai chat_model={model} billable_calls=0");

            // billable call 1 of 2: one tiny completion
            var chat = await OpenAIStandInTests.ChatAsync(
                client, caller, OpenAIStandInTests.ChatBodyFor(model!));
            Assert.True(
                (int)chat.StatusCode == 200,
                $"live chat answered {(int)chat.StatusCode}: " +
                SecretLeakScanner.Sanitize(chat.Body, secrets) + "\n" +
                SecretLeakScanner.Sanitize(host.Stdout + host.Stderr, secrets));

            // billable call 2 of 2: one tiny stream carrying usage
            var stream = await OpenAIStandInTests.ChatAsync(
                client, caller, OpenAIStandInTests.ChatStreamBodyFor(model!));
            Assert.True(
                (int)stream.StatusCode == 200,
                $"live stream answered {(int)stream.StatusCode}: " +
                SecretLeakScanner.Sanitize(stream.Body, secrets));
            Assert.Contains("[DONE]", stream.Body, StringComparison.Ordinal);

            var settled = await LiveHosts.WaitTokenCountersSettled(
                () => (
                    LiveHosts.CounterValue(host.Stdout, "credprox.usage.input_tokens"),
                    LiveHosts.CounterValue(host.Stdout, "credprox.usage.output_tokens")),
                300,
                20,
                1000, // one full window of the 1000 ms export this cell sets
                () => "token counters never settled nonzero; sanitized host output:\n" +
                      SecretLeakScanner.Sanitize(host.Stdout + host.Stderr, secrets));

            var log = host.Stdout + host.Stderr;
            Assert.DoesNotContain(apiKey, log, StringComparison.Ordinal);
            Assert.Empty(SecretLeakScanner.FindLeaks(log, secrets));
            _output.WriteLine(
                $"OBSERVED openai chat_model={model} chat=200 stream=200 " +
                $"billable_calls=2 input_tokens={settled.Inputs} " +
                $"output_tokens={settled.Outputs}");
        }
        finally
        {
            HostStops.Force(host, secrets);
        }
    }

    // parse helper for the vendor-body asserts: a non-JSON answer must surface
    // as a named failure carrying the sanitized body, not as a raw
    // JsonException through the test harness
    internal static JsonDocument? TryParseJson(string body)
    {
        try
        {
            return JsonDocument.Parse(body);
        }
        catch (JsonException)
        {
            return null;
        }
    }
}

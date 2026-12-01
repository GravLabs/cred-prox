using System.Text;
using System.Text.Json;
using Xunit;

namespace CredProx.LiveTests;

// The standing offline proof for the openai live cells against the vendor stand-in:
// the docs' StaticKey config carries the provider key to the vendor while a refusal
// by an unknown caller key never reaches it (/__calls does not move), and an upstream
// that reflects the bearer value back gets scrubbed — the caller sees
// "Bearer [redacted]", never the planted key (the openai.md scrub promise, proven at
// the stand-in the live run cannot count against).
[Collection("OpenAI")]
[Trait("Layer", "Offline")]
[Trait("Vendor", "openai")]
public sealed class OpenAIStandInTests
{
    private readonly OpenAIFixture _fixture;

    public OpenAIStandInTests(OpenAIFixture fixture)
    {
        _fixture = fixture;
    }

    // The docs/vendors/openai.md config block with only the endpoints and the secret
    // repointed; metering-opt-in on the route so the metered cells' peek installs.
    internal static Dictionary<string, string> HostEnv(
        OpenAIFixture fixture, string callerKeyHash, string providerKey, bool metered)
    {
        var env = new Dictionary<string, string>
        {
            ["Urls"] = OpenAIFixture.OfflineHostUrl,
            ["CredProx__Destinations__openai__Template"] = OpenAIFixture.StubUrl,
            ["CredProx__Credentials__openai__Type"] = "StaticKey",
            ["CredProx__Credentials__openai__Location"] = "Header",
            ["CredProx__Credentials__openai__Name"] = "Authorization",
            ["CredProx__Credentials__openai__Prefix"] = "Bearer ",
            ["CredProx__Credentials__openai__Secret"] = "secret:openai-api-key",
            ["CredProx__Secrets__openai-api-key"] = providerKey,
            ["ReverseProxy__Routes__openai__ClusterId"] = "openai",
            ["ReverseProxy__Routes__openai__Match__Path"] = "/openai/{**catch-all}",
            ["ReverseProxy__Routes__openai__Transforms__0__PathRemovePrefix"] = "/openai",
            ["ReverseProxy__Routes__openai__Metadata__CredProx.Destination"] = "openai",
            ["ReverseProxy__Routes__openai__Metadata__CredProx.Credential"] = "openai",
            ["ReverseProxy__Clusters__openai__Destinations__openai__Address"] =
                OpenAIFixture.StubUrl + "/",
            ["CredProx__Callers__offline-openai__Keys__0__KeyId"] = "offline-openai-key",
            ["CredProx__Callers__offline-openai__Keys__0__KeyHash"] = callerKeyHash,
            ["CredProx__Callers__offline-openai__Operations__0__Route"] = "openai",
            ["CredProx__Callers__offline-openai__Operations__0__Methods__0"] = "GET",
            ["CredProx__Callers__offline-openai__Operations__0__Paths__0"] = "/openai/v1/models",
            ["CredProx__Callers__offline-openai__Operations__1__Route"] = "openai",
            ["CredProx__Callers__offline-openai__Operations__1__Methods__0"] = "POST",
            ["CredProx__Callers__offline-openai__Operations__1__Paths__0"] =
                "/openai/v1/chat/completions",
        };
        if (metered)
        {
            // the route usage opt-in the metering leg reads (docs: CredProx.Metering.Usage
            // names the built-in reader format for this upstream)
            env["ReverseProxy__Routes__openai__Metadata__CredProx.Metering.Usage"] = "openai";
            // arms the usage parse like the AiGateway appsettings' CredProx:Metering
            // section does; this host has no baseline appsettings, so it arrives as env
            env["CredProx__Metering__MaxUsageParseBytes"] = "1048576";
            env["Metrics__Console"] = "true";
            env["OTEL_METRIC_EXPORT_INTERVAL"] = "1000";
        }

        return env;
    }

    [Fact]
    public async Task ModelsList_KeyInjectedAtVendor_ReflectionScrubbed_RefusalNeverReachesVendor()
    {
        await _fixture.StartStubAsync(doctor: "echo-key");
        var caller = "offline-openai-" + Guid.NewGuid().ToString("N");
        var secrets = new List<string> { OpenAIFixture.StubApiKey };
        var host = _fixture.StartHost(
            HostEnv(
                _fixture, AiGatewayFixture.CallerKeyConfig(caller),
                OpenAIFixture.StubApiKey, metered: false),
            secrets,
            OpenAIFixture.OfflineHostPort);
        try
        {
            await _fixture.WaitForHostAsync(host, OpenAIFixture.OfflineHostUrl);
            using var client = NewClient();

            var callsBefore = _fixture.StubCalls();
            var served = await ModelsAsync(client, caller);
            Assert.True(
                (int)served.StatusCode == 200,
                $"the stand-in answered {(int)served.StatusCode}: " +
                SecretLeakScanner.Sanitize(served.Body, secrets) + "\n" +
                SecretLeakScanner.Sanitize(host.Stdout + host.Stderr, secrets));
            Assert.Contains("\"list\"", served.Body, StringComparison.Ordinal);
            // the scrub promise: the reflected bearer is redacted for the caller even
            // though it reached the stand-in intact (the call counted below proves it)
            Assert.Contains("Bearer [redacted]", served.Body, StringComparison.Ordinal);
            Assert.DoesNotContain(OpenAIFixture.StubApiKey, served.Body, StringComparison.Ordinal);
            Assert.Equal(callsBefore + 1, _fixture.StubCalls());

            var wrong = await ModelsAsync(client, caller + "-wrong");
            Assert.True(
                (int)wrong.StatusCode == 401,
                $"unknown caller key answered {(int)wrong.StatusCode}");
            Assert.Contains(
                "application/problem+json", wrong.ContentType, StringComparison.Ordinal);
            Assert.Equal(callsBefore + 1, _fixture.StubCalls());

            var log = host.Stdout + host.Stderr;
            Assert.Empty(SecretLeakScanner.FindLeaks(log, secrets));
        }
        finally
        {
            HostStops.Force(host, secrets);
        }
    }

    internal static HttpClient NewClient() =>
        new() { BaseAddress = new Uri(OpenAIFixture.OfflineHostUrl) };

    internal static async Task<(int StatusCode, string Body, string ContentType)> ModelsAsync(
        HttpClient client, string callerKey)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, "/openai/v1/models");
        request.Headers.Add("X-CredProx-Key", callerKey);
        var response = await client.SendAsync(request);
        return ((int)response.StatusCode,
            await response.Content.ReadAsStringAsync(),
            response.Content.Headers.ContentType?.ToString() ?? string.Empty);
    }

    internal static async Task<(int StatusCode, string Body, string ContentType)> ChatAsync(
        HttpClient client, string callerKey, string body)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "/openai/v1/chat/completions");
        request.Headers.Add("X-CredProx-Key", callerKey);
        request.Content = new StringContent(body, Encoding.UTF8, "application/json");
        var response = await client.SendAsync(request, HttpCompletionOption.ResponseContentRead);
        return ((int)response.StatusCode,
            await response.Content.ReadAsStringAsync(),
            response.Content.Headers.ContentType?.ToString() ?? string.Empty);
    }

    // the tiny bodies the metered cells send offline and live alike: a handful
    // of output tokens (max_completion_tokens is the current chat-completions
    // spelling); the model comes from OpenAIChatModelChoice, never hard-coded —
    // the stub ignores the field and echoes the id back
    internal static string ChatBodyFor(string model) =>
        $$"""{"model":"{{model}}","max_completion_tokens":8,"messages":""" +
        """[{"role":"user","content":"hi"}]}""";

    internal static string ChatStreamBodyFor(string model) =>
        $$"""{"model":"{{model}}","max_completion_tokens":8,"stream":true,"stream_options":""" +
        """{"include_usage":true},"messages":[{"role":"user","content":"hi"}]}""";
}

// One place decides which chat model the openai cells call. The first live run
// proved a hard-coded id rots: gpt-4.1-nano answered 404 model_not_found
// ("has been deprecated") although it was the recommended cheap chat id when
// the cells were written. So the live cell reads the free /v1/models catalog
// and this picks the first preferred id the account actually carries;
// stub-mini sits LAST so the offline legs resolve against the stand-in through
// the same path. An explicit OPENAI_CHAT_MODEL (the runner exports it when the
// central file carries one) wins outright; nothing preferred and no override
// returns null — the live cell then skips naming the list rather than spending
// on an arbitrary model.
internal static class OpenAIChatModelChoice
{
    // small, cheap chat ids in preference order, stand-in id last; exact ids
    internal static readonly string[] Preference =
        ["gpt-4.1-mini", "gpt-4o-mini", "gpt-4.1", "gpt-4o", "stub-mini"];

    // modelsBody is a /v1/models response — pretty or compact, it is parsed,
    // never matched; a body without a usable data array yields null
    internal static string? Choose(string modelsBody, string? @override)
    {
        if (!string.IsNullOrWhiteSpace(@override))
        {
            return @override;
        }

        var listed = new List<string>();
        try
        {
            using var doc = JsonDocument.Parse(modelsBody);
            if (doc.RootElement.TryGetProperty("data", out var data)
                && data.ValueKind == JsonValueKind.Array)
            {
                foreach (var entry in data.EnumerateArray())
                {
                    if (entry.TryGetProperty("id", out var id)
                        && id.ValueKind == JsonValueKind.String)
                    {
                        listed.Add(id.GetString()!);
                    }
                }
            }
        }
        catch (JsonException)
        {
            // not a models body at all — no listed model
        }

        foreach (var candidate in Preference)
        {
            // exact-id only: a listed dated variant is not the preferred id
            if (listed.Contains(candidate, StringComparer.Ordinal))
            {
                return candidate;
            }
        }

        return null;
    }
}

// The offline metering proof for the streamed-completion live cell: against the
// stand-in's exact OpenAI wire shapes — a non-stream completion whose usage block
// says 7/5, and a stream whose final data event carries the same usage before [DONE]
// — the credprox.usage.input_tokens / output_tokens meters record exactly those
// numbers for this route (14/10 for the pair). The doctored shape proves the meter is
// reading the wire, not firing on the call: with the usage event stripped, the same
// stream answers 200 and the token meters stay at zero.
[Collection("OpenAI")]
[Trait("Layer", "Offline")]
[Trait("Vendor", "openai")]
public sealed class OpenAIMeteredStandInTests
{
    private readonly OpenAIFixture _fixture;

    public OpenAIMeteredStandInTests(OpenAIFixture fixture)
    {
        _fixture = fixture;
    }

    [Fact]
    public async Task ChatAndStream_UsageMeters_RecordExactlyTheWiresNumbers()
    {
        await _fixture.StartStubAsync();
        var caller = "offline-metered-" + Guid.NewGuid().ToString("N");
        var secrets = new List<string> { OpenAIFixture.StubApiKey };
        var host = _fixture.StartHost(
            OpenAIStandInTests.HostEnv(
                _fixture,
                AiGatewayFixture.CallerKeyConfig(caller),
                OpenAIFixture.StubApiKey,
                metered: true),
            secrets,
            OpenAIFixture.OfflineHostPort);
        try
        {
            await _fixture.WaitForHostAsync(host, OpenAIFixture.OfflineHostUrl);
            using var client = OpenAIStandInTests.NewClient();

            // the same run-time choose path the live cell drives; the stand-in
            // lists stub-mini, the preference's last entry, so offline resolves
            // — a null here is a fixture bug, not a skip
            var models = await OpenAIStandInTests.ModelsAsync(client, caller);
            Assert.True(
                (int)models.StatusCode == 200,
                $"the stand-in's models list answered {(int)models.StatusCode}: " +
                SecretLeakScanner.Sanitize(models.Body, secrets));
            var model = OpenAIChatModelChoice.Choose(models.Body, @override: null);
            Assert.True(
                model is not null,
                "the stand-in's models list no longer resolves through the "
                + "shared choice: " + SecretLeakScanner.Sanitize(models.Body, secrets));

            var plain = await OpenAIStandInTests.ChatAsync(
                client, caller, OpenAIStandInTests.ChatBodyFor(model!));
            Assert.True(
                (int)plain.StatusCode == 200,
                $"chat answered {(int)plain.StatusCode}: " +
                SecretLeakScanner.Sanitize(plain.Body, secrets) + "\n" +
                SecretLeakScanner.Sanitize(host.Stdout + host.Stderr, secrets));
            var streamed = await OpenAIStandInTests.ChatAsync(
                client, caller, OpenAIStandInTests.ChatStreamBodyFor(model!));
            Assert.True(
                (int)streamed.StatusCode == 200,
                $"stream answered {(int)streamed.StatusCode}: " +
                SecretLeakScanner.Sanitize(streamed.Body, secrets));
            Assert.Contains("[DONE]", streamed.Body, StringComparison.Ordinal);

            var settled = await LiveHosts.WaitTokenCountersSettled(
                () => (
                    LiveHosts.CounterValue(host.Stdout, "credprox.usage.input_tokens"),
                    LiveHosts.CounterValue(host.Stdout, "credprox.usage.output_tokens")),
                300,
                20,
                1000, // one full window of the 1000 ms export this cell sets
                () => "token counters never settled nonzero; sanitized host output:\n" +
                      SecretLeakScanner.Sanitize(host.Stdout + host.Stderr, secrets));
            Assert.Equal(14, settled.Inputs);
            Assert.Equal(10, settled.Outputs);

            var log = host.Stdout + host.Stderr;
            Assert.Empty(SecretLeakScanner.FindLeaks(log, secrets));
        }
        finally
        {
            HostStops.Force(host, secrets);
        }
    }

    [Fact]
    public async Task StreamWithoutUsageEvent_MetersStayAtZero_TheCallStillSucceeds()
    {
        await _fixture.StartStubAsync(doctor: "usage-absent");
        var caller = "offline-nousage-" + Guid.NewGuid().ToString("N");
        var secrets = new List<string> { OpenAIFixture.StubApiKey };
        var host = _fixture.StartHost(
            OpenAIStandInTests.HostEnv(
                _fixture,
                AiGatewayFixture.CallerKeyConfig(caller),
                OpenAIFixture.StubApiKey,
                metered: true),
            secrets,
            OpenAIFixture.OfflineHostPort);
        try
        {
            await _fixture.WaitForHostAsync(host, OpenAIFixture.OfflineHostUrl);
            using var client = OpenAIStandInTests.NewClient();
            // the free models call first, same choose path as every openai
            // chat cell; the doctor only drops the usage event, the catalog
            // is unaffected
            var models = await OpenAIStandInTests.ModelsAsync(client, caller);
            Assert.True(
                (int)models.StatusCode == 200,
                $"the stand-in's models list answered {(int)models.StatusCode}: " +
                SecretLeakScanner.Sanitize(models.Body, secrets));
            var model = OpenAIChatModelChoice.Choose(models.Body, @override: null);
            Assert.True(
                model is not null,
                "the stand-in's models list no longer resolves through the "
                + "shared choice: " + SecretLeakScanner.Sanitize(models.Body, secrets));
            var streamed = await OpenAIStandInTests.ChatAsync(
                client, caller, OpenAIStandInTests.ChatStreamBodyFor(model!));
            Assert.True(
                (int)streamed.StatusCode == 200,
                $"usage-less stream answered {(int)streamed.StatusCode}: " +
                SecretLeakScanner.Sanitize(streamed.Body, secrets));
            Assert.Contains("[DONE]", streamed.Body, StringComparison.Ordinal);

            // give any late-exported batch the exporter's own interval plus slack,
            // then hold: the wire carried no usage, so the token meters must stay
            // unreported (-1) or zero — a number here means the meter is NOT reading
            // the wire.
            await Task.Delay(2500);
            var inputs = LiveHosts.CounterValue(host.Stdout, "credprox.usage.input_tokens");
            var outputs = LiveHosts.CounterValue(host.Stdout, "credprox.usage.output_tokens");
            Assert.True(
                inputs <= 0 && outputs <= 0,
                $"usage-less stream still recorded input={inputs} output={outputs} — the meter " +
                "is not gated by the wire's usage block");
        }
        finally
        {
            HostStops.Force(host, secrets);
        }
    }
}

// The run-time chat-model choice, proven without a host: preference order over
// what the account lists (not list order), exact-id matching only, the explicit
// override winning outright, and null — the live cell's skip — when nothing
// preferred is listed or the body is no models body at all. The scripted bodies
// carry both wire shapes: pretty like the real API and the fixed stand-in,
// compact inside, so the parse never depends on formatting.
[Trait("Layer", "Offline")]
[Trait("Vendor", "openai")]
public sealed class OpenAIChatModelChoiceTests
{
    [Fact]
    public void PreferenceOrder_ExactMatch_OverrideWins_NullWhenNone()
    {
        // pretty body listing a mix: the first PREFERRED id wins, not the
        // first listed one
        Assert.Equal(
            "gpt-4o",
            OpenAIChatModelChoice.Choose(
                """{"object": "list", "data": [""" +
                """{"id": "gpt-5-nano", "object": "model"}, """ +
                """{"id": "gpt-4o", "object": "model"}, """ +
                """{"id": "stub-mini", "object": "model"}]}""",
                @override: null));
        // exact ids only: a listed dated variant is not the preferred id
        Assert.Equal(
            "gpt-4o-mini",
            OpenAIChatModelChoice.Choose(
                """{"object":"list","data":[{"id":"gpt-4.1-mini-2025-01-01"},""" +
                """{"id":"gpt-4o-mini"}]}""",
                @override: null));
        // the stand-in's own catalog resolves through the same path
        // (stub-mini is the preference's last entry)
        Assert.Equal(
            "stub-mini",
            OpenAIChatModelChoice.Choose(
                """{"object": "list", "data": [""" +
                """{"id": "stub-mini", "object": "model"}]}""",
                @override: null));
        // the override wins outright — over a fuller catalog and an empty one
        Assert.Equal(
            "my-model",
            OpenAIChatModelChoice.Choose(
                """{"object":"list","data":[{"id":"gpt-4.1-mini"}]}""",
                @override: "my-model"));
        Assert.Equal(
            "my-model",
            OpenAIChatModelChoice.Choose("""{"object":"list","data":[]}""", "my-model"));
        // nothing preferred listed -> null (the live cell skips, naming the list)
        Assert.Null(
            OpenAIChatModelChoice.Choose(
                """{"object":"list","data":[{"id":"gpt-3.5-turbo"}]}""",
                @override: null));
        // a whitespace-only override is not an override
        Assert.Null(
            OpenAIChatModelChoice.Choose("""{"object":"list","data":[]}""", "   "));
        // not a models body at all -> null, and no throw
        Assert.Null(
            OpenAIChatModelChoice.Choose("<html>gateway error</html>", @override: null));
    }
}

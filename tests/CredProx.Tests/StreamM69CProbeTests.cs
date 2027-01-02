using System.Net;
using System.Text;
using Microsoft.Extensions.Hosting;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// The probes for M69 slice C and the casing fix, at the wire: pool
/// rotation with position-only naming, the cooldown skipping the cooled key, the
/// exhausted answer with no vendor call, reload survival per position, and the
/// case-insensitive route-metadata matching (mixed-case opt-in enforces; a
/// case-variant unclaimed key refuses under Refuse without AddAi). Uncommitted
/// review evidence.
/// </summary>
public sealed class StreamM69CProbeTests : IDisposable
{
    private readonly List<IHost> _hosts = [];

    public void Dispose()
    {
        foreach (var host in _hosts)
        {
            host.Dispose();
        }
    }

    private static IDictionary<string, string?> Entries(
        string cooldownSeconds = "30", string secretA = "secret:pool-a", string secretB = "secret:pool-b")
    {
        var entries = AiProxyHost.RouteEntries("chat-app");
        entries["CredProx:Credentials:pool:Type"] = "KeyPool";
        entries["CredProx:Credentials:pool:Name"] = "X-Api-Key";
        entries["CredProx:Credentials:pool:Secrets:0"] = secretA;
        entries["CredProx:Credentials:pool:Secrets:1"] = secretB;
        entries["CredProx:Credentials:pool:CooldownSeconds"] = cooldownSeconds;
        entries["CredProx:Secrets:pool-a"] = "value-a";
        entries["CredProx:Secrets:pool-b"] = "value-b";
        entries["ReverseProxy:Routes:acme:Metadata:CredProx.Credential"] = "pool";
        return entries;
    }

    private (HttpClient Client, AiProxyHost.Logs Logs) Host(
        IDictionary<string, string?> entries,
        Func<HttpRequestMessage, int, HttpResponseMessage> responder,
        bool reloadable = false, bool ai = true)
    {
        var (host, client, _, logs) = AiProxyHost.Start(
            entries, reloadableSource: reloadable, ai: ai, responder: responder);
        _hosts.Add(host);
        return (client, logs);
    }

    private static HttpRequestMessage Get(string path = "/acme/v1/things")
    {
        var request = new HttpRequestMessage(HttpMethod.Get, "http://proxy" + path);
        request.Headers.Add("X-CredProx-Key", "credprox-demo-key-alpha");
        return request;
    }

    private static HttpResponseMessage EchoKey(HttpRequestMessage request, int status = 200)
    {
        var key = request.Headers.TryGetValues("X-Api-Key", out var values)
            ? string.Join(",", values)
            : "<none>";
        // The scrubber redacts the full secret value from the response body, so the
        // witness is the key's tail — distinct per key, never the value itself.
        if (key.Length >= 4)
        {
            key = key[^4..];
        }

        return new HttpResponseMessage((HttpStatusCode)status)
        {
            Content = new StringContent(key, Encoding.UTF8, "text/plain"),
        };
    }

    [Fact]
    public async Task Rotation_WitnessesBothKeys_NeverTheSecretValues()
    {
        var (client, logs) = Host(Entries(), (request, _) => EchoKey(request));
        var used = new HashSet<string>();
        for (var i = 0; i < 4; i++)
        {
            var body = await (await client.SendAsync(Get())).Content.ReadAsStringAsync();
            used.Add(body);
            Assert.DoesNotContain("value-a", body);
            Assert.DoesNotContain("value-b", body);
        }

        Assert.Equal(2, used.Count);
        Assert.DoesNotContain(logs.Messages, m => m.Contains("value-a") || m.Contains("value-b"));
    }

    [Fact]
    public async Task Cooldown_SkipsTheCooledKey_AndItReturnsAfterTheRetryAfter()
    {
        var calls = 0;
        var firstKey = "<none>";
        var (client, _) = Host(Entries(), (request, _) =>
        {
            calls++;
            var key = request.Headers.TryGetValues("X-Api-Key", out var values)
                ? string.Join(",", values)
                : "<none>";
            if (calls == 1)
            {
                firstKey = key;
            }

            return request.RequestUri!.Query.Contains("cool")
                ? new HttpResponseMessage(HttpStatusCode.TooManyRequests)
                {
                    Headers = { RetryAfter = System.Net.Http.Headers.RetryConditionHeaderValue.Parse("1") },
                    Content = new StringContent("cooled", Encoding.UTF8, "text/plain"),
                }
                : EchoKey(request);
        });

        Assert.Equal(HttpStatusCode.TooManyRequests, (await client.SendAsync(Get("/acme/v1/things?cool"))).StatusCode);
        var second = await (await client.SendAsync(Get())).Content.ReadAsStringAsync();
        Assert.NotEqual(firstKey, second); // the cooled key was skipped
        await Task.Delay(1500);
        var third = await (await client.SendAsync(Get())).Content.ReadAsStringAsync();
        Assert.Equal(3, calls); // the post-expiry request still reached the vendor
        Assert.NotEqual("<none>", third);
    }

    [Fact]
    public async Task Exhausted_Answers429_WithTheCode_AndNoVendorCall()
    {
        var calls = 0;
        var (client, _) = Host(Entries("1"), (request, _) =>
        {
            calls++;
            return request.RequestUri!.Query.Contains("cool")
                ? new HttpResponseMessage(HttpStatusCode.TooManyRequests)
                {
                    Headers = { RetryAfter = System.Net.Http.Headers.RetryConditionHeaderValue.Parse("5") },
                    Content = new StringContent("cooled", Encoding.UTF8, "text/plain"),
                }
                : EchoKey(request);
        });

        await client.SendAsync(Get("/acme/v1/things?cool"));
        await client.SendAsync(Get("/acme/v1/things?cool"));
        var exhausted = await client.SendAsync(Get());
        Assert.Equal(HttpStatusCode.TooManyRequests, exhausted.StatusCode);
        Assert.Contains("credprox.key_pool_cooled", await exhausted.Content.ReadAsStringAsync());
        Assert.True(exhausted.Headers.TryGetValues("Retry-After", out _));
        Assert.Equal(2, calls); // the exhausted request made no vendor call
    }

    [Fact]
    public async Task Reload_ResetsOnlyThePositionWhoseReferenceChanged()
    {
        var (host, client, reloadable, _) = AiProxyHost.Start(
            Entries("5"), reloadableSource: true,
            responder: (request, _) => request.RequestUri!.Query.Contains("cool")
                ? new HttpResponseMessage(HttpStatusCode.TooManyRequests)
                {
                    Headers = { RetryAfter = System.Net.Http.Headers.RetryConditionHeaderValue.Parse("60") },
                    Content = new StringContent("cooled", Encoding.UTF8, "text/plain"),
                }
                : EchoKey(request));
        _hosts.Add(host);

        // Cool position 0 (whatever key it took) for 60s.
        await client.SendAsync(Get("/acme/v1/things?cool"));
        // Change only position 1's reference: position 0 stays cooled.
        reloadable!.Set("CredProx:Credentials:pool:Secrets:1", "secret:pool-b2");
        reloadable!.Set("CredProx:Secrets:pool-b2", "value-b2");
        reloadable!.Reload();
        var afterB = await (await client.SendAsync(Get())).Content.ReadAsStringAsync();
        Assert.NotEqual("<none>", afterB);
        // Now change position 0's reference too: its cooldown resets, both positions usable.
        reloadable!.Set("CredProx:Credentials:pool:Secrets:0", "secret:pool-a2");
        reloadable!.Set("CredProx:Secrets:pool-a2", "value-a2");
        reloadable!.Reload();
        var seen = new HashSet<string>();
        for (var i = 0; i < 4; i++)
        {
            seen.Add(await (await client.SendAsync(Get())).Content.ReadAsStringAsync());
        }

        Assert.Equal(2, seen.Count);
    }

    [Fact]
    public async Task MixedCaseOptIn_EnforcesExactlyLikeTheCanonicalSpelling()
    {
        var entries = Entries();
        entries["ReverseProxy:Routes:acme:Metadata:CredProx.AI.Models"] = "body";
        entries["CredProxAI:Models:Callers:chat-app:0"] = "gpt-4";
        entries.Remove("ReverseProxy:Routes:acme:Metadata:CredProx.AI.Models");
        entries["ReverseProxy:Routes:acme:Metadata:CREDPROX.AI.MODELS"] = "body";
        var (client, _) = Host(entries, (request, _) => EchoKey(request));
        var refused = new HttpRequestMessage(HttpMethod.Post, "http://proxy/acme/v1/chat/completions")
        {
            Content = new StringContent("""{"model":"gpt-3.5"}""", Encoding.UTF8, "application/json"),
        };
        refused.Headers.Add("X-CredProx-Key", "credprox-demo-key-alpha");
        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(refused)).StatusCode);
        var allowed = new HttpRequestMessage(HttpMethod.Post, "http://proxy/acme/v1/chat/completions")
        {
            Content = new StringContent("""{"model":"gpt-4"}""", Encoding.UTF8, "application/json"),
        };
        allowed.Headers.Add("X-CredProx-Key", "credprox-demo-key-alpha");
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(allowed)).StatusCode);
    }

    [Fact]
    public void CaseVariantUnclaimedKey_RefusesUnderRefuseWithoutAddAi()
    {
        var entries = AiProxyHost.RouteEntries("chat-app");
        entries["ReverseProxy:Routes:acme:Metadata:CREDPROX.AI.TYPO"] = "x";
        entries["CredProx:RouteMetadata:UnknownKeys"] = "Refuse";
        Assert.ThrowsAny<Exception>(() => AiProxyHost.Start(entries, ai: false));
    }

    [Fact]
    public async Task Concurrent429s_RaceOnTheKeys_AndExhaustsWithoutAFurtherVendorCall()
    {
        var calls = 0;
        var (client, _) = Host(Entries("5"), (request, _) =>
        {
            calls++;
            return request.RequestUri!.Query.Contains("cool")
                ? new HttpResponseMessage(HttpStatusCode.TooManyRequests)
                {
                    Headers = { RetryAfter = System.Net.Http.Headers.RetryConditionHeaderValue.Parse("5") },
                    Content = new StringContent("cooled", Encoding.UTF8, "text/plain"),
                }
                : EchoKey(request);
        });

        var race = await Task.WhenAll(Enumerable.Range(0, 8)
            .Select(_ => client.SendAsync(Get("/acme/v1/things?cool"))));
        Assert.All(race, r => Assert.Equal(HttpStatusCode.TooManyRequests, r.StatusCode));
        var callsBeforeExhausted = calls;
        var exhausted = await client.SendAsync(Get());
        Assert.Equal(HttpStatusCode.TooManyRequests, exhausted.StatusCode);
        Assert.Contains("credprox.key_pool_cooled", await exhausted.Content.ReadAsStringAsync());
        Assert.Equal(callsBeforeExhausted, calls); // the exhausted request made no vendor call
        Assert.InRange(callsBeforeExhausted, 2, 8); // at least both keys were raced, at most all eight
    }

    [Fact]
    public async Task RetryAfterFarFuture_CoolsTheWholeWindow_ThereIsNoCap()
    {
        var (client, _) = Host(Entries("1"), (request, _) =>
            request.RequestUri!.Query.Contains("cool")
                ? new HttpResponseMessage(HttpStatusCode.TooManyRequests)
                {
                    Headers = { RetryAfter = System.Net.Http.Headers.RetryConditionHeaderValue.Parse("3600") },
                    Content = new StringContent("cooled", Encoding.UTF8, "text/plain"),
                }
                : EchoKey(request));

        await client.SendAsync(Get("/acme/v1/things?cool"));
        await client.SendAsync(Get("/acme/v1/things?cool"));
        var exhausted = await client.SendAsync(Get());
        Assert.Equal(HttpStatusCode.TooManyRequests, exhausted.StatusCode);
        var retry = exhausted.Headers.First(v => v.Key == "Retry-After").Value.First();
        var seconds = double.Parse(retry);
        Assert.InRange(seconds, 3500, 3600); // the full window, uncapped
    }

    [Fact]
    public async Task ZeroRetryAfter_LeavesTheKeyHealthy()
    {
        var calls = 0;
        var (client, _) = Host(Entries("30"), (request, _) =>
        {
            calls++;
            return request.RequestUri!.Query.Contains("cool")
                ? new HttpResponseMessage(HttpStatusCode.TooManyRequests)
                {
                    Headers = { RetryAfter = System.Net.Http.Headers.RetryConditionHeaderValue.Parse("0") },
                    Content = new StringContent("cooled", Encoding.UTF8, "text/plain"),
                }
                : EchoKey(request);
        });

        await client.SendAsync(Get("/acme/v1/things?cool"));
        var after = await client.SendAsync(Get());
        Assert.Equal(HttpStatusCode.OK, after.StatusCode);
        Assert.Equal(2, calls); // the zero-cooled key was not skipped
    }

    [Fact]
    public async Task HttpDateInPast_ClampsToZero_AndTheKeyStaysHealthy()
    {
        var calls = 0;
        var (client, _) = Host(Entries("30"), (request, _) =>
        {
            calls++;
            return request.RequestUri!.Query.Contains("cool")
                ? new HttpResponseMessage(HttpStatusCode.TooManyRequests)
                {
                    Headers = { RetryAfter = System.Net.Http.Headers.RetryConditionHeaderValue.Parse(
                        DateTimeOffset.UtcNow.AddSeconds(-10).ToString("R")) },
                    Content = new StringContent("cooled", Encoding.UTF8, "text/plain"),
                }
                : EchoKey(request);
        });

        await client.SendAsync(Get("/acme/v1/things?cool"));
        var after = await client.SendAsync(Get());
        Assert.Equal(HttpStatusCode.OK, after.StatusCode);
        Assert.Equal(2, calls);
    }

    [Fact]
    public async Task NoKeyValue_EverInLogsOrProblems()
    {
        var (client, logs) = Host(Entries("1"), (request, _) =>
            request.RequestUri!.Query.Contains("cool")
                ? new HttpResponseMessage(HttpStatusCode.TooManyRequests)
                {
                    Headers = { RetryAfter = System.Net.Http.Headers.RetryConditionHeaderValue.Parse("2") },
                    Content = new StringContent("cooled", Encoding.UTF8, "text/plain"),
                }
                : EchoKey(request));

        for (var i = 0; i < 4; i++)
        {
            await client.SendAsync(Get("/acme/v1/things?cool"));
        }

        var exhausted = await client.SendAsync(Get());
        var body = await exhausted.Content.ReadAsStringAsync();
        Assert.Equal(HttpStatusCode.TooManyRequests, exhausted.StatusCode);
        foreach (var message in logs.Messages)
        {
            Assert.DoesNotContain("value-a", message);
            Assert.DoesNotContain("value-b", message);
            Assert.DoesNotContain("lue-a", message);
            Assert.DoesNotContain("lue-b", message);
        }

        Assert.DoesNotContain("value-a", body);
        Assert.DoesNotContain("value-b", body);
        Assert.DoesNotContain("lue-a", body);
        Assert.DoesNotContain("lue-b", body);
    }

    // --- mutation-kill cells ---

    private sealed class FakeSecrets : CredProx.Abstractions.ISecretAccessor
    {
        public ValueTask<string> GetSecretAsync(string name, CancellationToken cancellationToken) =>
            name == "secret:empty"
                ? ValueTask.FromResult(string.Empty)
                : ValueTask.FromResult("value-" + name);
    }

    private static CredProx.Abstractions.CredentialRequestContext Ctx(string credential) => new()
    {
        CredentialName = credential,
    };

    [Fact]
    public async Task Validator_EmptyName_FailsStartup()
    {
        var entries = Entries();
        entries.Remove("CredProx:Credentials:pool:Name");
        var error = Assert.ThrowsAny<Exception>(() => AiProxyHost.Start(entries));
        Assert.Contains("KeyPool requires a Name", error.ToString());
    }

    [Fact]
    public async Task Validator_ZeroCooldown_FailsStartup()
    {
        var entries = Entries("0");
        var error = Assert.ThrowsAny<Exception>(() => AiProxyHost.Start(entries));
        Assert.Contains("CooldownSeconds must be positive", error.ToString());
    }

    [Fact]
    public async Task Validator_EmptySecrets_FailsStartup()
    {
        var entries = Entries();
        entries.Remove("CredProx:Credentials:pool:Secrets:0");
        entries.Remove("CredProx:Credentials:pool:Secrets:1");
        var error = Assert.ThrowsAny<Exception>(() => AiProxyHost.Start(entries));
        Assert.Contains("at least one Secret", error.ToString());
    }

    [Fact]
    public async Task Provider_NullArguments_Throw()
    {
        var provider = new KeyPoolProvider(TimeProvider.System);
        var options = new KeyPoolOptions { Name = "X-Api-Key", Secrets = ["secret:a"] };
        await Assert.ThrowsAsync<ArgumentNullException>(
            () => provider.GetCredentialAsync(null!, new FakeSecrets(), Ctx("pool"), default).AsTask());
        await Assert.ThrowsAsync<ArgumentNullException>(
            () => provider.GetCredentialAsync(options, null!, Ctx("pool"), default).AsTask());
        await Assert.ThrowsAsync<ArgumentNullException>(
            () => provider.GetCredentialAsync(options, new FakeSecrets(), null!, default).AsTask());
    }

    [Fact]
    public async Task Provider_EmptyResolvedValue_FailsTheRequest()
    {
        var entries = Entries();
        entries["CredProx:Credentials:pool:Secrets:0"] = "secret:empty";
        // The startup validator resolves secret references first, so an empty
        // resolution fails the load before any request reaches the provider.
        var error = Assert.ThrowsAny<Exception>(() => AiProxyHost.Start(entries));
        Assert.Contains("does not resolve", error.ToString());
    }

    [Fact]
    public async Task Exhausted_RetryAfterIsTheShortestWindow()
    {
        var seen = new List<string>();
        var (client, _) = Host(Entries("1"), (request, _) =>
        {
            var key = request.Headers.TryGetValues("X-Api-Key", out var values)
                ? string.Join(",", values)
                : "<none>";
            seen.Add(key);
            var seconds = key.EndsWith("a") ? "3600" : "5";
            return new HttpResponseMessage(HttpStatusCode.TooManyRequests)
            {
                Headers = { RetryAfter = System.Net.Http.Headers.RetryConditionHeaderValue.Parse(seconds) },
                Content = new StringContent("cooled", Encoding.UTF8, "text/plain"),
            };
        });

        await client.SendAsync(Get("/acme/v1/things?cool"));
        await client.SendAsync(Get("/acme/v1/things?cool"));
        var exhausted = await client.SendAsync(Get());
        Assert.Equal(HttpStatusCode.TooManyRequests, exhausted.StatusCode);
        var retry = double.Parse(exhausted.Headers.First(v => v.Key == "Retry-After").Value.First());
        Assert.InRange(retry, 4, 6); // the short window, not the long one
    }

    [Fact]
    public async Task Cool_NegativeDuration_ClampsToZero_KeepsTheKeyHealthy()
    {
        var provider = new KeyPoolProvider(TimeProvider.System);
        var options = new KeyPoolOptions { Name = "X-Api-Key", Secrets = ["secret:a", "secret:b"], CooldownSeconds = 30 };
        await provider.GetCredentialAsync(options, new FakeSecrets(), Ctx("pool"), default);
        provider.Cool("pool", 0, TimeSpan.FromSeconds(-5));
        var value = await provider.GetCredentialAsync(options, new FakeSecrets(), Ctx("pool"), default);
        Assert.False(string.IsNullOrEmpty(value));
    }

    [Fact]
    public async Task Cool_OutOfRangePositions_AreIgnored()
    {
        var provider = new KeyPoolProvider(TimeProvider.System);
        var options = new KeyPoolOptions { Name = "X-Api-Key", Secrets = ["secret:a"], CooldownSeconds = 30 };
        await provider.GetCredentialAsync(options, new FakeSecrets(), Ctx("pool"), default);
        provider.Cool("pool", -1, TimeSpan.FromSeconds(5));
        provider.Cool("pool", 99, TimeSpan.FromSeconds(5));
        provider.Cool("pool", 1, TimeSpan.FromSeconds(5)); // == Slots.Count, the boundary
        var value = await provider.GetCredentialAsync(options, new FakeSecrets(), Ctx("pool"), default);
        Assert.False(string.IsNullOrEmpty(value));
    }

    [Fact]
    public async Task Reconcile_ShrinkResetsTheCounter()
    {
        var provider = new KeyPoolProvider(TimeProvider.System);
        var two = new KeyPoolOptions { Name = "X-Api-Key", Secrets = ["secret:a", "secret:b"], CooldownSeconds = 30 };
        await provider.GetCredentialAsync(two, new FakeSecrets(), Ctx("pool"), default);
        await provider.GetCredentialAsync(two, new FakeSecrets(), Ctx("pool"), default);
        var one = new KeyPoolOptions { Name = "X-Api-Key", Secrets = ["secret:a"], CooldownSeconds = 30 };
        var value = await provider.GetCredentialAsync(one, new FakeSecrets(), Ctx("pool"), default);
        Assert.Equal("value-secret:a", value);
    }

    [Fact]
    public void ResponseFeature_NullProvider_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => new KeyPoolResponseFeature(null!, TimeProvider.System));
    }
}

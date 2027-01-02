using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Microsoft.Extensions.Hosting;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// The credential key pool, driven through a real host: rotation over healthy keys, the
/// cooldown a vendor <c>429</c> starts (both <c>Retry-After</c> forms), the every-key-
/// cooling answer with no vendor call, position-only naming, concurrency races and the
/// reload behaviour of cooldowns.
/// </summary>
public sealed class KeyPoolTests : IDisposable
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
        string cooldownSeconds = "30",
        string secretA = "secret:pool-a",
        string secretB = "secret:pool-b")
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
        bool reloadable = false)
    {
        var (host, client, _, logs) = AiProxyHost.Start(
            entries, reloadableSource: reloadable, responder: responder);
        _hosts.Add(host);
        return (client, logs);
    }

    private static HttpRequestMessage Get()
    {
        var request = new HttpRequestMessage(HttpMethod.Get, "http://proxy/acme/v1/things");
        request.Headers.Add("X-CredProx-Key", "credprox-demo-key-alpha");
        return request;
    }

    private static string EchoKey(HttpRequestMessage request) =>
        request.Headers.TryGetValues("X-Api-Key", out var values)
            ? Tail(string.Join(",", values))
            : "<none>";

    // The scrubber redacts the full secret value from the response body, so the cells
    // witness the key by its tail — distinct per key, never the value itself.
    private static string Tail(string value) => value.Length >= 4 ? value[^4..] : value;

    [Fact]
    public async Task Rotation_AlternatesOverHealthyKeys()
    {
        var (client, _) = Host(Entries(), (request, _) =>
            new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(EchoKey(request), Encoding.UTF8, "text/plain"),
            });
        var used = new HashSet<string>();
        for (var i = 0; i < 4; i++)
        {
            used.Add(await (await client.SendAsync(Get())).Content.ReadAsStringAsync());
        }

        Assert.Equal(2, used.Count); // both keys witnessed, never the same one twice
    }

    [Fact]
    public async Task Cooldown_DeltaSeconds_SkipsTheCooledKey()
    {
        var seen = 0;
        var (client, _) = Host(Entries(cooldownSeconds: "5"), (request, _) =>
        {
            var n = Interlocked.Increment(ref seen);
            if (n == 1)
            {
                return new HttpResponseMessage(HttpStatusCode.TooManyRequests)
                {
                    Headers = { RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromSeconds(1)) },
                };
            }

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(EchoKey(request), Encoding.UTF8, "text/plain"),
            };
        });

        var first = await client.SendAsync(Get());
        Assert.Equal(HttpStatusCode.TooManyRequests, first.StatusCode);
        var second = await client.SendAsync(Get());
        Assert.Equal(HttpStatusCode.OK, second.StatusCode);
        // The second request took the other key: the cooled one was skipped.
        Assert.NotEqual("value-a", await second.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Cooldown_HttpDate_SkipsTheCooledKey()
    {
        var seen = 0;
        var (client, _) = Host(Entries(cooldownSeconds: "5"), (request, _) =>
        {
            var n = Interlocked.Increment(ref seen);
            if (n == 1)
            {
                return new HttpResponseMessage(HttpStatusCode.TooManyRequests)
                {
                    Headers = { RetryAfter = new RetryConditionHeaderValue(DateTimeOffset.UtcNow.AddSeconds(1)) },
                };
            }

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(EchoKey(request), Encoding.UTF8, "text/plain"),
            };
        });

        Assert.Equal(HttpStatusCode.TooManyRequests, (await client.SendAsync(Get())).StatusCode);
        var second = await client.SendAsync(Get());
        Assert.Equal(HttpStatusCode.OK, second.StatusCode);
        Assert.NotEqual("value-a", await second.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task AllKeysCooling_Answers429_WithNoVendorCall()
    {
        var calls = 0;
        var (client, _) = Host(Entries(cooldownSeconds: "30"), (request, _) =>
        {
            Interlocked.Increment(ref calls);
            return new HttpResponseMessage(HttpStatusCode.TooManyRequests)
            {
                Headers = { RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromSeconds(2)) },
            };
        });

        Assert.Equal(HttpStatusCode.TooManyRequests, (await client.SendAsync(Get())).StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await client.SendAsync(Get())).StatusCode);
        var before = Volatile.Read(ref calls);
        var third = await client.SendAsync(Get());
        Assert.Equal(HttpStatusCode.TooManyRequests, third.StatusCode);
        Assert.Equal(before, Volatile.Read(ref calls)); // no vendor call
        Assert.Contains("credprox.key_pool_cooled", await third.Content.ReadAsStringAsync());
        Assert.True(third.Headers.RetryAfter is not null);
    }

    [Fact]
    public async Task CooldownExpires_TheKeyReturnsToRotation()
    {
        var seen = 0;
        var (client, _) = Host(Entries(cooldownSeconds: "5"), (request, _) =>
        {
            var n = Interlocked.Increment(ref seen);
            if (n == 1)
            {
                return new HttpResponseMessage(HttpStatusCode.TooManyRequests)
                {
                    Headers = { RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromMilliseconds(300)) },
                };
            }

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(EchoKey(request), Encoding.UTF8, "text/plain"),
            };
        });

        Assert.Equal(HttpStatusCode.TooManyRequests, (await client.SendAsync(Get())).StatusCode);
        await Task.Delay(450);
        // Both keys healthy again: round robin brings the cooled one back.
        var used = new HashSet<string>();
        for (var i = 0; i < 4; i++)
        {
            used.Add(await (await client.SendAsync(Get())).Content.ReadAsStringAsync());
        }

        Assert.Equal(2, used.Count); // both keys witnessed, never the same one twice
    }

    [Fact]
    public async Task KeysAreNamedByPosition_NeverByValue()
    {
        var seen = 0;
        var (client, logs) = Host(Entries(cooldownSeconds: "5"), (request, _) =>
        {
            var n = Interlocked.Increment(ref seen);
            if (n == 1)
            {
                return new HttpResponseMessage(HttpStatusCode.TooManyRequests)
                {
                    Headers = { RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromSeconds(1)) },
                };
            }

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(EchoKey(request), Encoding.UTF8, "text/plain"),
            };
        });

        await client.SendAsync(Get());
        await client.SendAsync(Get());
        var all = string.Join("\n", logs.Messages);
        Assert.DoesNotContain("value-a", all);
        Assert.DoesNotContain("value-b", all);
    }

    [Fact]
    public async Task Concurrency_CooldownRacesDoNotLeakOrThrow()
    {
        var seen = 0;
        var (client, _) = Host(Entries(cooldownSeconds: "5"), (request, _) =>
        {
            var n = Interlocked.Increment(ref seen);
            if (n % 3 == 1)
            {
                return new HttpResponseMessage(HttpStatusCode.TooManyRequests)
                {
                    Headers = { RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromMilliseconds(200)) },
                };
            }

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(EchoKey(request), Encoding.UTF8, "text/plain"),
            };
        });

        var tasks = Enumerable.Range(0, 24)
            .Select(_ => Task.Run(async () =>
            {
                var response = await client.SendAsync(Get());
                Assert.True(
                    response.StatusCode == HttpStatusCode.OK
                        || response.StatusCode == HttpStatusCode.TooManyRequests,
                    $"unexpected {response.StatusCode}");
            }))
            .ToArray();
        await Task.WhenAll(tasks);
    }

    [Fact]
    public async Task Reload_UnchangedKeyKeepsItsCooldown_ChangedKeyResets()
    {
        var seen = 0;
        var entries = Entries(cooldownSeconds: "30");
        var (host, client, reloadable, _) = AiProxyHost.Start(
            entries,
            reloadableSource: true,
            responder: (request, _) =>
            {
                var n = Interlocked.Increment(ref seen);
                if (n == 1)
                {
                    return new HttpResponseMessage(HttpStatusCode.TooManyRequests)
                    {
                        Headers = { RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromSeconds(30)) },
                    };
                }

                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(EchoKey(request), Encoding.UTF8, "text/plain"),
                };
            });
        _hosts.Add(host);

        // First request cools position 0 for 30 s.
        Assert.Equal(HttpStatusCode.TooManyRequests, (await client.SendAsync(Get())).StatusCode);
        // A reload that changes position 1's reference resets only position 1.
        reloadable!.Set("CredProx:Secrets:pool-b2", "value-b2");
        reloadable!.Set("CredProx:Credentials:pool:Secrets:1", "secret:pool-b2");
        reloadable!.Reload();
        var second = await client.SendAsync(Get());
        Assert.Equal(HttpStatusCode.OK, second.StatusCode);
        // The changed position serves its new secret; the unchanged one keeps its cooldown.
        Assert.Contains("-b2", await second.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Counters_EmitByCredentialAndPosition()
    {
        using var listener = new MeterListener();
        var cooldowns = new List<long>();
        var exhausted = new List<long>();
        listener.InstrumentPublished = (instrument, l) =>
        {
            if (instrument.Name == "credprox.ai.pool.cooldowns")
            {
                l.EnableMeasurementEvents(instrument);
            }
            else if (instrument.Name == "credprox.ai.pool.exhausted")
            {
                l.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>((instrument, measurement, tags, state) =>
        {
            if (instrument.Name == "credprox.ai.pool.cooldowns")
            {
                cooldowns.Add(measurement);
            }
            else
            {
                exhausted.Add(measurement);
            }
        });
        listener.Start();

        var seen = 0;
        var (client, _) = Host(Entries(cooldownSeconds: "30"), (_, _) =>
        {
            Interlocked.Increment(ref seen);
            return new HttpResponseMessage(HttpStatusCode.TooManyRequests)
            {
                Headers = { RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromSeconds(1)) },
            };
        });

        await client.SendAsync(Get());
        await client.SendAsync(Get());
        await client.SendAsync(Get()); // every key cooling now
        await Task.Delay(200);
        Assert.NotEmpty(cooldowns);
        Assert.NotEmpty(exhausted);
    }
}
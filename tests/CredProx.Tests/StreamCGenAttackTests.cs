using System.Net;
using System.Net.Http;
using System.Security.Cryptography.X509Certificates;
using CredProx;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Xunit;
using Yarp.ReverseProxy.Forwarder;
namespace CredProx.Tests;

/// <summary>
/// Generation-mixing attacks: the served credential, destination and connection
/// generations must always come from one configuration version. Host A proxies through an in-process transport and
/// observes the credential's header and the destination's host; host B proxies
/// over real mTLS to a Kestrel upstream and observes the credential's header and
/// the connection's certificate subject. The deterministic R/R2 case is the
/// lead's; the randomized run injects failures and asserts every served set.
/// Uncommitted review evidence.
/// </summary>
public sealed class StreamCGenAttackTests
{
    private static X509Certificate2 Cert(int v) => TestCertificates.CreateSelfSigned($"lease-cert-v{v}");

    private static Dictionary<string, string?> BaseEntries(int credV, int destV, int connV) =>
        new()
        {
            ["CredProx:Credentials:review:Type"] = "StaticKey",
            ["CredProx:Credentials:review:Secret"] = "secret:review-key",
            ["CredProx:Credentials:review:Name"] = $"X-Review{credV}",
            ["CredProx:Secrets:review-key"] = "review-key-value",
            ["CredProx:Destinations:acme:Template"] = $"http://upstream{destV}.example/acme",
            ["CredProx:Connections:contoso:ClientCertificate"] = $"secret:contoso-cert{connV}",
            ["CredProx:Secrets:contoso-cert1"] = TestCertificates.PfxBase64(Cert(1)),
            ["CredProx:Secrets:contoso-cert2"] = TestCertificates.PfxBase64(Cert(2)),
            ["CredProx:Secrets:contoso-cert3"] = TestCertificates.PfxBase64(Cert(3)),
            ["ReverseProxy:Routes:acme:ClusterId"] = "acme",
            ["ReverseProxy:Routes:acme:Match:Path"] = "/acme/{**catch-all}",
            ["ReverseProxy:Routes:acme:Metadata:CredProx.Destination"] = "acme",
            ["ReverseProxy:Routes:acme:Metadata:CredProx.Credential"] = "review",
            ["ReverseProxy:Clusters:acme:Metadata:CredProx.Connection"] = "contoso",
            ["ReverseProxy:Clusters:acme:Destinations:static:Address"] = "http://static.example/",
        };

    private static (IHost HostA, IHost HostB, IHost UpstreamA, IHost UpstreamB,
        ReloadableMemoryConfigurationProvider ProvA, ReloadableMemoryConfigurationProvider ProvB,
        List<(string Header, string Host)> SeenA, List<(string Header, string Subject)> SeenB,
        List<string?> Logs, string UrlB) BuildOut(int credV, int destV, int connV)
    {
        var seenA = new List<(string, string)>();
        var seenB = new List<(string, string)>();
        var logs = new List<string?>();

        var upstreamA = new HostBuilder()
            .ConfigureWebHost(web =>
            {
                web.UseTestServer();
                web.Configure(app => app.Run(context =>
                {
                    var header = context.Request.Headers
                        .FirstOrDefault(h => h.Key.StartsWith("X-Review", StringComparison.Ordinal)).Key;
                    seenA.Add((header, context.Request.Host.Host));
                    return context.Response.WriteAsync("ok");
                }));
            })
            .Start();
        var transport = upstreamA.GetTestServer().CreateHandler();

        var upstreamB = new HostBuilder()
            .ConfigureWebHost(web =>
            {
                web.UseKestrel(o => o.Listen(IPAddress.Loopback, 0, l => l.UseHttps(https =>
                {
                    https.ServerCertificate = Cert(1);
                    https.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
                    https.AllowAnyClientCertificate();
                })));
                web.ConfigureLogging(l => l.ClearProviders());
                web.Configure(app => app.Run(ctx =>
                {
                    var header = ctx.Request.Headers
                        .FirstOrDefault(h => h.Key.StartsWith("X-Review", StringComparison.Ordinal)).Key;
                    seenB.Add((header, ctx.Connection.ClientCertificate?.Subject ?? ""));
                    ctx.Response.Headers.Connection = "close";
                    return ctx.Response.WriteAsync("ok");
                }));
            })
            .Start();
        var port = upstreamB.Services.GetRequiredService<IServer>()
            .Features.Get<IServerAddressesFeature>()!.Addresses.First();
        var urlB = port.Replace("http://", "https://");

        var entriesA = BaseEntries(credV, destV, connV);
        var entriesB = BaseEntries(credV, destV, connV);
        entriesB["CredProx:Destinations:acme:Template"] = urlB + "/acme";
        var sourceA = new ReloadableMemoryConfigurationSource(entriesA);
        var sourceB = new ReloadableMemoryConfigurationSource(entriesB);

        IHost BuildHost(ReloadableMemoryConfigurationSource source, Action<IServiceCollection> extra) => new HostBuilder()
            .ConfigureAppConfiguration(build => build.Add(source))
            .ConfigureLogging(l => l.AddProvider(new CapturingLoggerProvider(logs)))
            .ConfigureServices((context, services) =>
            {
                services.AddCredProxTokenCache();
                services.AddCredProxConfigurationSecrets(context.Configuration);
                services.AddCredProxBuiltInCredentials();
                services.AddCredProxCredentials(context.Configuration);
                services.AddRouting();
                services.AddReverseProxy()
                    .LoadFromConfig(context.Configuration.GetSection("ReverseProxy"))
                    .AddCredProx(context.Configuration);
                extra(services);
            })
            .ConfigureWebHost(web =>
            {
                web.UseTestServer();
                web.Configure(app =>
                {
                    app.UseRouting();
                    app.UseEndpoints(endpoints => endpoints.MapReverseProxy());
                });
            })
            .Start();

        var hostA = BuildHost(
            sourceA,
            services => services.AddSingleton<IForwarderHttpClientFactory>(sp => new InProcessTransportFactory(sp, transport)));
        var hostB = BuildHost(
            sourceB,
            services => services.AddSingleton<IForwarderHttpClientFactory>(sp => new TrustingFactory(sp)));

        var provA = ((IConfigurationRoot)hostA.Services.GetRequiredService<IConfiguration>()).Providers
            .OfType<ReloadableMemoryConfigurationProvider>().Single();
        var provB = ((IConfigurationRoot)hostB.Services.GetRequiredService<IConfiguration>()).Providers
            .OfType<ReloadableMemoryConfigurationProvider>().Single();
        return (hostA, hostB, upstreamA, upstreamB, provA, provB, seenA, seenB, logs, urlB);
    }

    private static async Task<(int Cred, int Dest, int Conn)> ProbeAsync(
        HttpClient clientA, HttpClient clientB, string urlB,
        List<(string Header, string Host)> seenA, List<(string Header, string Subject)> seenB,
        List<string?> logs, (int Cred, int Dest, int Conn) expected)
    {
        var lastA = "none";
        var lastB = "none";
        (int Cred, int Dest, int Conn) served = default;
        for (var attempt = 0; attempt < 100; attempt++)
        {
            var a = await clientA.GetAsync("/acme/x");
            lastA = a.StatusCode.ToString();
            var b = a.StatusCode == HttpStatusCode.OK ? await clientB.GetAsync(urlB + "/acme/x") : null;
            lastB = b?.StatusCode.ToString() ?? "skipped";
            if (a.StatusCode == HttpStatusCode.OK && b is { StatusCode: HttpStatusCode.OK })
            {
                served = (
                    int.Parse(seenA[^1].Header["X-Review".Length..]),
                    int.Parse(seenA[^1].Host["upstream".Length..^".example".Length]),
                    int.Parse(seenB[^1].Subject[^1].ToString()));
                if (served == expected)
                {
                    return served;
                }
            }

            await Task.Delay(50);
        }

        throw new TimeoutException(
            $"the served set never reached {expected} (last {served}, A={lastA}, B={lastB}): "
            + string.Join(" | ", logs.Where(l => l is not null)));
    }

    private static void SetBoth(
        ReloadableMemoryConfigurationProvider a, ReloadableMemoryConfigurationProvider b,
        string key, string value)
    {
        a.Set(key, value);
        b.Set(key, value);
    }

    private static void SetA(
        ReloadableMemoryConfigurationProvider a, string key, string value)
    {
        a.Set(key, value);
    }

    private static void Reload(ReloadableMemoryConfigurationProvider a, ReloadableMemoryConfigurationProvider b)
    {
        a.Reload();
        b.Reload();
    }

    [Fact]
    public async Task GenMix_RThenR2_EveryServedSetComesFromOneGeneration()
    {
        var (hostA, hostB, upstreamA, upstreamB, provA, provB, seenA, seenB, logs, urlB) = BuildOut(1, 1, 1);
        using (hostA)
        using (hostB)
        using (upstreamA)
        using (upstreamB)
        {
            var clientA = hostA.GetTestServer().CreateClient();
            var clientB = hostB.GetTestServer().CreateClient();

            Assert.Equal(
                urlB + "/acme",
                ((IConfigurationRoot)hostB.Services.GetRequiredService<IConfiguration>())["CredProx:Destinations:acme:Template"]);
            Assert.Equal((1, 1, 1), await ProbeAsync(clientA, clientB, urlB, seenA, seenB, logs, (1, 1, 1)));

            // R: the credential and the connection move to v2 while the destination
            // breaks; nothing may publish.
            SetBoth(provA, provB, "CredProx:Credentials:review:Name", "X-Review2");
            SetBoth(provA, provB, "CredProx:Destinations:acme:Template", "not-an-address");
            SetBoth(provA, provB, "CredProx:Connections:contoso:ClientCertificate", "secret:contoso-cert2");
            Reload(provA, provB);
            Assert.Equal((1, 1, 1), await ProbeAsync(clientA, clientB, urlB, seenA, seenB, logs, (1, 1, 1)));

            // R2: the destination is fixed at v2 on BOTH hosts (A over the stand-in,
            // B over its mTLS upstream) and the connection moves to v3; the served
            // set must be one generation, not cred/dest R2 with conn R. Fail closed:
            // while the destination was broken, nothing published, so this clean
            // reload publishes all three together.
            provA.Set("CredProx:Destinations:acme:Template", "http://upstream2.example/acme");
            provB.Set("CredProx:Destinations:acme:Template", urlB + "/acme2");
            SetBoth(provA, provB, "CredProx:Connections:contoso:ClientCertificate", "secret:contoso-cert3");
            Reload(provA, provB);
            var served = await ProbeAsync(clientA, clientB, urlB, seenA, seenB, logs, (2, 2, 3));
            // R2 published cred 2 (set in R), dest 2 (fixed here) and conn 3; the
            // stale-connection defect served (2, 2, 1) instead.
            Assert.True(
                served == (2, 2, 3),
                $"served {served}, expected (2, 2, 3); logs: " + string.Join(" | ", logs.Where(l => l is not null)));
        }
    }

    // Fail closed: a section that keeps failing holds the WHOLE reload — including
    // unrelated secret rotations — until it loads cleanly. The credential changes
    // on every broken reload and nothing publishes; the validator refuses each
    // load; fixing the destination then publishes the latest generation of all
    // three at once.
    [Fact]
    public async Task GenMix_ChronicFailure_HoldsTheWholeReloadUntilItLoadsCleanly()
    {
        var (hostA, hostB, upstreamA, upstreamB, provA, provB, seenA, seenB, logs, urlB) = BuildOut(1, 1, 1);
        using (hostA)
        using (hostB)
        using (upstreamA)
        using (upstreamB)
        {
            var clientA = hostA.GetTestServer().CreateClient();
            var clientB = hostB.GetTestServer().CreateClient();
            Assert.Equal((1, 1, 1), await ProbeAsync(clientA, clientB, urlB, seenA, seenB, logs, (1, 1, 1)));

            // Three reloads, each rotating the credential while the destination
            // stays broken: nothing publishes and each load is refused.
            for (var round = 2; round <= 4; round++)
            {
                SetBoth(provA, provB, "CredProx:Credentials:review:Name", $"X-Review{round}");
                SetBoth(provA, provB, "CredProx:Destinations:acme:Template", "not-an-address");
                Reload(provA, provB);
                Assert.Equal((1, 1, 1), await ProbeAsync(clientA, clientB, urlB, seenA, seenB, logs, (1, 1, 1)));
            }
            // Both hosts validate each refused reload, so three broken rounds log
            // six refusals.
            Assert.Equal(
                6,
                logs.Count(l => l is not null && l.Contains("Failed to apply the new config")));

            // Fixing the destination publishes the latest generation of all three:
            // credential 4, destination 4, connection still 1 (never rotated).
            provA.Set("CredProx:Destinations:acme:Template", "http://upstream4.example/acme");
            provB.Set("CredProx:Destinations:acme:Template", urlB + "/acme4");
            Reload(provA, provB);
            Assert.Equal((4, 4, 1), await ProbeAsync(clientA, clientB, urlB, seenA, seenB, logs, (4, 4, 1)));
        }
    }

    [Fact]
    public async Task GenMix_RandomizedReloadsWithFailures_AlwaysServeOneGeneration()
    {
        var random = new Random(20270101);
        var (hostA, hostB, upstreamA, upstreamB, provA, provB, seenA, seenB, logs, urlB) = BuildOut(1, 1, 1);
        using (hostA)
        using (hostB)
        using (upstreamA)
        using (upstreamB)
        {
            var clientA = hostA.GetTestServer().CreateClient();
            var clientB = hostB.GetTestServer().CreateClient();

            Assert.Equal((1, 1, 1), await ProbeAsync(clientA, clientB, urlB, seenA, seenB, logs, (1, 1, 1)));

            var expected = (1, 1, 1);
            for (var round = 0; round < 12; round++)
            {
                var credV = random.Next(1, 4);
                var destV = random.Next(1, 4);
                var connV = random.Next(1, 4);
                SetBoth(provA, provB, "CredProx:Credentials:review:Name", $"X-Review{credV}");
                SetBoth(provA, provB, "CredProx:Connections:contoso:ClientCertificate", $"secret:contoso-cert{connV}");
                SetA(provA, "CredProx:Destinations:acme:Template", $"http://upstream{destV}.example/acme");
                var broke = random.Next(4) == 0; // inject a failure in one part
                if (broke)
                {
                    switch (round % 3)
                    {
                        case 0:
                            SetA(provA, "CredProx:Destinations:acme:Template", "not-an-address");
                            break;
                        case 1:
                            SetBoth(provA, provB, "CredProx:Credentials:review:Name", "");
                            break;
                        default:
                            SetBoth(provA, provB, "CredProx:Connections:contoso:ClientCertificate", "secret:missing-cert");
                            break;
                    }
                }

                Reload(provA, provB);
                if (!broke)
                {
                    expected = (credV, destV, connV);
                }

                var served = await ProbeAsync(clientA, clientB, urlB, seenA, seenB, logs, expected);
                Assert.Equal(expected, served);
            }
        }
    }

    private static async Task WaitFor(Func<Task<bool>> condition, Func<string> because)
    {
        for (var attempt = 0; attempt < 100; attempt++)
        {
            if (await condition())
            {
                return;
            }

            await Task.Delay(50);
        }

        throw new TimeoutException(because());
    }

    private sealed class InProcessTransportFactory(IServiceProvider services, HttpMessageHandler transport)
        : CredProxForwarderHttpClientFactory(services)
    {
        protected override HttpMessageHandler WrapHandler(
            ForwarderHttpClientContext context, HttpMessageHandler handler)
        {
            handler.Dispose();
            return ComposePipeline(context, transport);
        }
    }

    private sealed class TrustingFactory(IServiceProvider services)
        : CredProxForwarderHttpClientFactory(services)
    {
        protected override void ConfigureHandler(ForwarderHttpClientContext context, SocketsHttpHandler handler)
        {
            base.ConfigureHandler(context, handler);
            handler.SslOptions.RemoteCertificateValidationCallback = (_, _, _, _) => true;
        }
    }
}

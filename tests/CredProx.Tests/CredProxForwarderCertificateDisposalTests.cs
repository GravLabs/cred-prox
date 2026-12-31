using System.Net;
using System.Net.Http;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using CredProx;
using CredProx.Abstractions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;
using Yarp.ReverseProxy.Forwarder;

namespace CredProx.Tests;

/// <summary>
/// A cluster's client certificate is disposed with the client that presented it: the
/// factory's <c>CertificateOwningHandler</c> owns the collection and disposes it when YARP
/// retires the client, so a replaced certificate's Windows key leaves the user's key store
/// at the retire point instead of waiting for garbage collection. YARP retires lazily — the
/// replaced client is disposed when the next request rebuilds it — so an in-flight request
/// on the old client still completes.
/// </summary>
public sealed class CredProxForwarderCertificateDisposalTests
{
    /// <summary>Exposes the protected seams, exactly as a plugin subclass would.</summary>
    private sealed class TestFactory : CredProxForwarderHttpClientFactory, IDisposable
    {
        private readonly ServiceProvider _services;

        public TestFactory(ServiceProvider services) : base(services) => _services = services;

        public void Configure(ForwarderHttpClientContext context, SocketsHttpHandler handler) =>
            ConfigureHandler(context, handler);
        public HttpMessageHandler Wrap(ForwarderHttpClientContext context, HttpMessageHandler handler) =>
            WrapHandler(context, handler);
        public void Dispose() => _services.Dispose();
    }

    private static ForwarderHttpClientContext Context(string clusterId = "cluster-1") =>
        new()
        {
            ClusterId = clusterId,
            NewConfig = new Yarp.ReverseProxy.Configuration.HttpClientConfig(),
            OldConfig = new Yarp.ReverseProxy.Configuration.HttpClientConfig(),
            NewMetadata = new Dictionary<string, string> { [CredProxMetadata.Connection] = "contoso" },
        };

    private static (TestFactory Factory, ConnectionRegistry Registry, ReloadableMemoryConfigurationProvider Reloadable, X509Certificate2 First) Build()
    {
        var first = TestCertificates.CreateSelfSigned("dispose-cert-a");
        var source = new ReloadableMemoryConfigurationSource(new Dictionary<string, string?>
        {
            ["CredProx:Connections:contoso:ClientCertificate"] = "secret:contoso-cert",
            ["CredProx:Secrets:contoso-cert"] = TestCertificates.PfxBase64(first),
        });
        var config = new ConfigurationBuilder().Add(source).Build();
        var reloadable = (ReloadableMemoryConfigurationProvider)config.Providers
            .OfType<ReloadableMemoryConfigurationProvider>().Single();
        var registry = new ConnectionBinder(
            config,
            new SecretAccessorFactory(new ConfigurationSecretSource(config)),
            NullLoggerFactory.Instance).Bind();
        var collection = new ServiceCollection();
        collection.AddSingleton(registry);
        collection.AddSingleton<IOptions<RefreshOn401Options>>(Options.Create(new RefreshOn401Options()));
        var services = collection.BuildServiceProvider();
        return (new TestFactory(services), registry, reloadable, first);
    }

    private static X509Certificate2 PresentedCertificate(SocketsHttpHandler handler) =>
        Assert.IsType<X509Certificate2>(Assert.Single(handler.SslOptions.ClientCertificates!));

    [Fact]
    public void ReloadDisposesTheReplacedCertificateWhenTheClientRetires()
    {
        var (factory, registry, reloadable, first) = Build();
        using (factory)
        {
            var handlerA = new SocketsHttpHandler();
            factory.Configure(Context(), handlerA);
            var chainA = factory.Wrap(Context(), handlerA);
            var oldCertificate = PresentedCertificate(handlerA);

            using var second = TestCertificates.CreateSelfSigned("dispose-cert-b");
            reloadable.Set("CredProx:Secrets:contoso-cert", TestCertificates.PfxBase64(second));
            reloadable.Reload();
            Assert.True(registry.TryGet("contoso", out var connection));
            connection!.Refresh();

            var handlerB = new SocketsHttpHandler();
            factory.Configure(Context(), handlerB);
            var chainB = factory.Wrap(Context(), handlerB);
            Assert.NotEqual(oldCertificate.Thumbprint, PresentedCertificate(handlerB).Thumbprint);

            // YARP retires the replaced client here; the certificate it presented dies with it.
            chainA.Dispose();
            Assert.Equal(IntPtr.Zero, oldCertificate.Handle);

            chainB.Dispose();
        }
    }

    [Fact]
    public async Task RequestInFlightDuringReloadStillCompletes()
    {
        var (factory, registry, reloadable, first) = Build();
        using (factory)
        {
            var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var transport = new GatedTransport(gate.Task);
            var handlerA = new SocketsHttpHandler();
            factory.Configure(Context(), handlerA);
            var chainA = factory.Wrap(Context(), transport);
            var oldCertificate = PresentedCertificate(handlerA);

            using var client = new HttpClient(chainA, disposeHandler: false);
            var pending = client.GetAsync("https://upstream/api", CancellationToken.None);

            using var second = TestCertificates.CreateSelfSigned("dispose-cert-b");
            reloadable.Set("CredProx:Secrets:contoso-cert", TestCertificates.PfxBase64(second));
            reloadable.Reload();
            Assert.True(registry.TryGet("contoso", out var connection));
            connection!.Refresh();

            var handlerB = new SocketsHttpHandler();
            factory.Configure(Context(), handlerB);
            var chainB = factory.Wrap(Context(), handlerB);

            // The retire point lands while the request is in flight; the request must not see
            // its certificate torn out from under it.
            chainA.Dispose();
            gate.SetResult();
            using var response = await pending;
            Assert.Equal(IntPtr.Zero, oldCertificate.Handle);

            chainB.Dispose();
        }
    }

    [Fact]
    public void ShutdownDisposesTheCurrentCertificate()
    {
        var (factory, _, _, _) = Build();
        using (factory)
        {
            var handler = new SocketsHttpHandler();
            factory.Configure(Context(), handler);
            var chain = factory.Wrap(Context(), handler);
            var certificate = PresentedCertificate(handler);

            chain.Dispose();
            Assert.Equal(IntPtr.Zero, certificate.Handle);
        }
    }


    [Fact]
    public async Task SharedConnection_RetiringOneClusterKeepsTheOtherHandshaking()
    {
        var (factory, registry, reloadable, first) = Build();
        using (factory)
        {
            using var serverCertificate = TestCertificates.CreateSelfSigned("dispose-server");
            using var host = new HostBuilder()
                .ConfigureWebHost(web =>
                {
                    web.UseKestrel(o => o.Listen(IPAddress.Loopback, 0, l => l.UseHttps(https =>
                    {
                        https.ServerCertificate = serverCertificate;
                        https.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
                        https.AllowAnyClientCertificate();
                    })));
                    web.ConfigureLogging(l => l.ClearProviders());
                    web.Configure(app => app.Run(ctx =>
                    {
                        // Close after every response so each request handshakes afresh:
                        // a pooled connection would never touch the certificate again.
                        ctx.Response.Headers.Connection = "close";
                        return ctx.Response.WriteAsync("ok");
                    }));
                })
                .Start();
            var port = host.Services.GetRequiredService<IServer>()
                .Features.Get<IServerAddressesFeature>()!.Addresses.First();
            var url = port.Replace("http://", "https://");

            var contextA = Context("cluster-a");
            var contextB = Context("cluster-b");
            var handlerA = new SocketsHttpHandler();
            factory.Configure(contextA, handlerA);
            var chainA = factory.Wrap(contextA, handlerA);
            var handlerB = new SocketsHttpHandler();
            handlerB.SslOptions.RemoteCertificateValidationCallback = (_, _, _, _) => true;
            factory.Configure(contextB, handlerB);
            var chainB = factory.Wrap(contextB, handlerB);
            using var clientB = new HttpClient(chainB, disposeHandler: false);
            using (var warm = await clientB.GetAsync(url))
            {
                Assert.Equal(HttpStatusCode.OK, warm.StatusCode);
            }

            // Rotate and rebuild cluster A; retire A's old chain while B still presents the
            // old certificate. Without the lease, retiring A disposes the shared instance.
            using var second = TestCertificates.CreateSelfSigned("dispose-cert-b");
            reloadable.Set("CredProx:Secrets:contoso-cert", TestCertificates.PfxBase64(second));
            reloadable.Reload();
            Assert.True(registry.TryGet("contoso", out var connection));
            connection!.Refresh();
            var handlerA2 = new SocketsHttpHandler();
            factory.Configure(contextA, handlerA2);
            var chainA2 = factory.Wrap(contextA, handlerA2);

            chainA.Dispose();
            using var again = await clientB.GetAsync(url);
            Assert.Equal(HttpStatusCode.OK, again.StatusCode);

            chainA2.Dispose();
            chainB.Dispose();
        }
    }

    /// <summary>A transport that holds every request until the gate opens.</summary>
    private sealed class GatedTransport(Task gate) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            await gate.ConfigureAwait(false);
            return new HttpResponseMessage(System.Net.HttpStatusCode.OK) { RequestMessage = request };
        }
    }
}
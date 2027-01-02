using System.Collections.Concurrent;
using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Yarp.ReverseProxy.Forwarder;

namespace CredProx.Tests;

/// <summary>
/// The in-process host the AI legs and the route-metadata claim check are driven
/// against: a real Kestrel-on-TestServer host with the CredProx transform, the stub
/// transport answering upstream, and every log line collected.
/// </summary>
internal static class AiProxyHost
{
    internal static (IHost Host, HttpClient Client, ReloadableMemoryConfigurationProvider? Reloadable, Logs Logs) Start(
        IDictionary<string, string?> entries,
        bool reloadableSource = false,
        bool ai = true,
        Func<HttpRequestMessage, int, HttpResponseMessage>? responder = null,
        Action<IServiceCollection>? extraServices = null)
    {
        var logs = new Logs();
        var builder = new HostBuilder()
            .ConfigureAppConfiguration(build =>
            {
                if (reloadableSource)
                {
                    build.Add(new ReloadableMemoryConfigurationSource(entries));
                }
                else
                {
                    build.AddInMemoryCollection(entries);
                }
            })
            .ConfigureServices((context, services) =>
            {
                services.AddRouting();
                services.AddReverseProxy()
                    .LoadFromConfig(context.Configuration.GetSection("ReverseProxy"))
                    .AddCredProx(context.Configuration);
                var credprox = services.AddCredProx(context.Configuration).AddOperations();
                if (ai)
                {
                    credprox.AddAi();
                }

                services.AddSingleton<IForwarderHttpClientFactory>(sp => new StubTransport(
                    sp, responder ?? ((_, _) => new HttpResponseMessage(HttpStatusCode.OK))));
                extraServices?.Invoke(services);
            })
            .ConfigureLogging(logging =>
            {
                logging.ClearProviders();
                logging.AddProvider(logs);
                logging.SetMinimumLevel(LogLevel.Debug);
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

        var reloadable = reloadableSource
            ? ((IConfigurationRoot)builder.Services.GetRequiredService<IConfiguration>()).Providers
                .OfType<ReloadableMemoryConfigurationProvider>().Single()
            : null;
        return (builder, builder.GetTestClient(), reloadable, logs);
    }

    /// <summary>The route + cluster + metadata entries the AI legs read.</summary>
    internal static Dictionary<string, string?> RouteEntries(
        string callerKey, string? modelsMetadata = null, string? usageFormat = "openai") => new()
    {
        ["CredProx:Callers:chat-app:Keys:0:KeyId"] = "chat-app-key-1",
        ["CredProx:Callers:chat-app:Keys:0:KeyHash"] =
            "sha256:4c13d4365a4e71b581731dbbf9de254ad40e24808f7afcee4e30f67b698868cc",
        ["CredProx:Destinations:acme:Template"] = "http://static.example/",
        ["ReverseProxy:Routes:acme:ClusterId"] = "acme",
        ["ReverseProxy:Routes:acme:Match:Path"] = "/acme/{**catch-all}",
        ["ReverseProxy:Routes:acme:Metadata:CredProx.Destination"] = "acme",
        ["ReverseProxy:Routes:acme:Metadata:CredProx.Credential"] = "acme-key",
        ["ReverseProxy:Clusters:acme:Destinations:static:Address"] = "http://static.example/",
        ["ReverseProxy:Clusters:acme:Metadata:CredProx.Connection"] = "acme-conn",
        ["CredProx:Credentials:acme-key:Type"] = "StaticKey",
        ["CredProx:Credentials:acme-key:Secret"] = "secret:acme-key",
        ["CredProx:Credentials:acme-key:Name"] = "X-Api-Key",
        ["CredProx:Secrets:acme-key"] = "vendor-key",
        ["CredProx:Connections:acme-conn:ClientCertificate"] = "secret:acme-cert",
        ["CredProx:Secrets:acme-cert"] = TestCertificates.PemBundle(TestCertificates.CreateSelfSigned("acme")),
    };

    internal sealed class Logs : ILoggerProvider
    {
        public ConcurrentQueue<string> Messages { get; } = [];

        public ILogger CreateLogger(string categoryName) => new Collector(Messages);

        public void Dispose()
        {
        }

        private sealed class Collector(ConcurrentQueue<string> messages) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
                messages.Enqueue(formatter(state, exception) + " " + exception?.ToString());
        }
    }

    private sealed class StubTransport(IServiceProvider services, Func<HttpRequestMessage, int, HttpResponseMessage> responder)
        : CredProxForwarderHttpClientFactory(services)
    {
        protected override HttpMessageHandler WrapHandler(
            ForwarderHttpClientContext context, HttpMessageHandler handler)
        {
            // Compose through the factory so the response dispatch chain (the response
            // features, refresh-on-401) runs around the stub, exactly as it does around
            // a real transport.
            handler.Dispose();
            return ComposePipeline(context, new ResponderHandler(responder));
        }

        private sealed class ResponderHandler(Func<HttpRequestMessage, int, HttpResponseMessage> responder)
            : HttpMessageHandler
        {
            protected override Task<HttpResponseMessage> SendAsync(
                HttpRequestMessage request, CancellationToken cancellationToken) =>
                Task.FromResult(responder(request, 0));
        }
    }
}
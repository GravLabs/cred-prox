using System.Net.WebSockets;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Xunit;
namespace CredProx.Tests;
/// <summary>
/// The scrubbing refusal on a real Kestrel host over both wire shapes: the
/// HTTP/1.1 upgrade refused with the problem document, and the HTTP/2
/// extended-CONNECT WebSocket refused the same way while it is allowed to echo
/// when scrubbing is off. The host runs h2c on a second listener so the
/// extended CONNECT is the framework's own feature, not a header guess.
/// </summary>
public sealed class UpgradeRefusalIntegrationTests
{
    // Each test owns its port set: xunit runs the two facts in parallel.
    private const int StubPort = 5201;
    private const int HostOnH1 = 5202;
    private const int HostOnH2 = 5203;
    private const int StubPortTwo = 5206;
    private const int HostOnH1Two = 5207;
    private const int HostOnH2Two = 5208;
    private const int HostOffH1Two = 5209;
    private const int HostOffH2Two = 5210;

    [Fact]
    public async Task Http11Upgrade_IsRefusedWithTheProblemDocument_WhenScrubbingIsOn()
    {
        await using var stub = await Stub.StartAsync(StubPort);
        await using var host = await Host.StartAsync(scrubbing: true, h1: HostOnH1, h2: HostOnH2, stubPort: StubPort);
        using var client = new HttpClient { BaseAddress = new Uri($"http://localhost:{HostOnH1}") };
        using var request = new HttpRequestMessage(HttpMethod.Get, "/ws");
        request.Headers.Add("Connection", "Upgrade");
        request.Headers.Add("Upgrade", "websocket");
        request.Headers.Add("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==");
        request.Headers.Add("Sec-WebSocket-Version", "13");
        using var response = await client.SendAsync(request);
        Assert.Equal(System.Net.HttpStatusCode.Forbidden, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains("credprox.upgrade_refused", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Http2WebSocket_IsRefused_WhenScrubbingIsOn_AndEchoes_WhenItIsOff()
    {
        await using var stub = await Stub.StartAsync(StubPortTwo);
        await using var hostOn = await Host.StartAsync(scrubbing: true, h1: HostOnH1Two, h2: HostOnH2Two, stubPort: StubPortTwo);
        await using var hostOff = await Host.StartAsync(scrubbing: false, h1: HostOffH1Two, h2: HostOffH2Two, stubPort: StubPortTwo);

        await Assert.ThrowsAsync<WebSocketException>(() =>
            ConnectWebSocketAsync(HostOnH2Two));

        using var socket = await ConnectWebSocketAsync(HostOffH2Two);
        var send = new byte[] { (byte)'h', (byte)'i' };
        await socket.SendAsync(send, WebSocketMessageType.Text, true, CancellationToken.None);
        var buffer = new byte[1024];
        var received = await socket.ReceiveAsync(buffer, CancellationToken.None);
        Assert.Equal("hi", System.Text.Encoding.UTF8.GetString(buffer, 0, received.Count));
    }

    private static async Task<ClientWebSocket> ConnectWebSocketAsync(int port)
    {
        var socket = new ClientWebSocket();
        socket.Options.HttpVersion = System.Net.HttpVersion.Version20;
        socket.Options.HttpVersionPolicy = System.Net.Http.HttpVersionPolicy.RequestVersionExact;
        // HTTP/2 WebSockets need an explicit message invoker at ConnectAsync.
        using var invoker = new System.Net.Http.HttpMessageInvoker(
            new System.Net.Http.SocketsHttpHandler());
        await socket.ConnectAsync(
            new Uri($"ws://localhost:{port}/ws"), invoker, CancellationToken.None);
        return socket;
    }

    /// <summary>The WebSocket echo stand-in the hosts proxy to.</summary>
    private sealed class Stub : IAsyncDisposable
    {
        private WebApplication? _app;
        public static async Task<Stub> StartAsync(int port)
        {
            var stub = new Stub();
            // A previous run's stub may still be releasing its port when this
            // one starts; retry the bind a few times before giving up.
            for (var attempt = 0; ; attempt++)
            {
                try
                {
                    return await StartCoreAsync(stub, port);
                }
                catch (IOException) when (attempt < 5)
                {
                    await Task.Delay(500);
                }
            }
        }
        private static async Task<Stub> StartCoreAsync(Stub stub, int port)
        {
            var builder = WebApplication.CreateBuilder();
            builder.WebHost.UseUrls($"http://localhost:{port}");
            builder.Logging.ClearProviders();
            var app = builder.Build();
            app.UseWebSockets();
            app.Map("/ws", async context =>
            {
                if (!context.WebSockets.IsWebSocketRequest)
                {
                    context.Response.StatusCode = StatusCodes.Status400BadRequest;
                    return;
                }

                using var socket = await context.WebSockets.AcceptWebSocketAsync();
                var buffer = new byte[1024];
                while (socket.State == WebSocketState.Open)
                {
                    var result = await socket.ReceiveAsync(buffer, CancellationToken.None);
                    if (result.MessageType == WebSocketMessageType.Close)
                    {
                        break;
                    }

                    await socket.SendAsync(
                        buffer.AsMemory(0, result.Count), result.MessageType,
                        result.EndOfMessage, CancellationToken.None);
                }
            });
            await app.StartAsync();
            stub._app = app;
            return stub;
        }
        public async ValueTask DisposeAsync()
        {
            if (_app is not null)
            {
                await _app.StopAsync();
                await _app.DisposeAsync();
            }
        }
    }

    /// <summary>A CredProx host with the proxy route, on one HTTP/1.1 and one h2c listener.</summary>
    private sealed class Host : IAsyncDisposable
    {
        private WebApplication? _app;
        public static async Task<Host> StartAsync(bool scrubbing, int h1, int h2, int stubPort)
        {
            var host = new Host();
            var builder = WebApplication.CreateBuilder();
            builder.WebHost.UseKestrel(options =>
            {
                options.ListenLocalhost(h1);
                options.ListenLocalhost(h2, o => o.Protocols = HttpProtocols.Http2);
            });
            builder.Logging.ClearProviders();
            builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["CredProx:Scrubbing:Enabled"] = scrubbing ? "true" : "false",
                ["ReverseProxy:Routes:ws:ClusterId"] = "vendor",
                ["ReverseProxy:Routes:ws:Match:Path"] = "/ws",
                ["ReverseProxy:Clusters:vendor:Destinations:vendor:Address"]
                    = $"http://localhost:{stubPort}/",
            });
            builder.Services.AddCredProx(builder.Configuration);
            builder.Services.AddReverseProxy()
                .LoadFromConfig(builder.Configuration.GetSection("ReverseProxy"))
                .AddCredProx();
            var app = builder.Build();
            app.MapReverseProxy();
            await app.StartAsync();
            host._app = app;
            return host;
        }
        public async ValueTask DisposeAsync()
        {
            if (_app is not null)
            {
                await _app.StopAsync();
                await _app.DisposeAsync();
            }
        }
    }
}
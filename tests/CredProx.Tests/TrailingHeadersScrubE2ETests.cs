using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Xunit;
using Yarp.ReverseProxy.Configuration;

namespace CredProx.Tests;

/// <summary>
/// Audit lead: the response scrubber owns response headers and the body — trailer
/// fields are outside both, so the decisive caller-facing fact is whether a vendor's
/// chunked trailer can cross the proxy to the caller at all. The vendor here is a raw
/// loopback socket that hand-writes its HTTP bytes, so the trailer frame is certainly
/// on the wire. A Kestrel vendor cannot be used for this: on HTTP/1.1 Kestrel exposes
/// no IHttpResponseTrailersFeature at all (a probe of exactly that shape found the
/// feature null on this host — response trailers there are HTTP/2 and later), so a
/// Kestrel-written vendor silently never sends a trailer and the caller-side assert
/// would prove nothing. The proxy is the real Kestrel + YARP + CredProx stack, and
/// the caller reads TrailingHeaders on the ordinary consumer surface.
/// </summary>
public sealed class TrailingHeadersScrubE2ETests : IAsyncLifetime
{
    private const string Secret = "vendor-h-key-value";

    private readonly CancellationTokenSource _stop = new();
    private readonly TcpListener _vendor = new(IPAddress.Loopback, 0);
    private readonly TaskCompletionSource<string> _vendorSawAuthorization =
        new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly IHost _proxy;
    private readonly int _proxyPort;
    private readonly Task _vendorLoop;

    public TrailingHeadersScrubE2ETests()
    {
        _vendor.Start();
        _vendorLoop = Task.Run(() => VendorLoopAsync(_stop.Token));
        var vendorPort = ((IPEndPoint)_vendor.LocalEndpoint).Port;

        var entries = new Dictionary<string, string?>
        {
            ["CredProx:Credentials:hkey:Type"] = "StaticKey",
            ["CredProx:Credentials:hkey:Secret"] = "secret:h-key",
            ["CredProx:Credentials:hkey:Name"] = "Authorization",
            ["CredProx:Secrets:h-key"] = Secret,
        };
        var route = new RouteConfig
        {
            RouteId = "trailers",
            ClusterId = "v",
            Match = new RouteMatch { Path = "/vendor" },
            Metadata = new Dictionary<string, string> { [CredProxMetadata.Credential] = "hkey" },
        };
        var cluster = new ClusterConfig
        {
            ClusterId = "v",
            Destinations = new Dictionary<string, DestinationConfig>
            {
                ["static"] = new() { Address = $"http://127.0.0.1:{vendorPort}/" },
            },
        };
        _proxy = new HostBuilder()
            .ConfigureAppConfiguration(build => build.AddInMemoryCollection(entries))
            .ConfigureServices((context, services) =>
            {
                services.AddCredProxTokenCache();
                services.AddCredProxConfigurationSecrets(context.Configuration);
                services.AddCredProxBuiltInCredentials();
                services.AddCredProxCredentials(context.Configuration);
                services.AddRouting();
                services.AddReverseProxy().LoadFromMemory([route], [cluster]).AddCredProx(context.Configuration);
            })
            .ConfigureLogging(logging => logging.ClearProviders())
            .ConfigureWebHost(web =>
            {
                web.UseKestrel(options =>
                    options.Listen(IPAddress.Loopback, 0, l => l.Protocols = HttpProtocols.Http1));
                web.Configure(app =>
                {
                    app.UseRouting();
                    app.UseEndpoints(endpoints => endpoints.MapReverseProxy());
                });
            })
            .Start();
        _proxyPort = new Uri(_proxy.Services
            .GetRequiredService<IServer>()
            .Features.Get<IServerAddressesFeature>()!
            .Addresses.First()).Port;
    }

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync()
    {
        await _proxy.StopAsync();
        _proxy.Dispose();
        _stop.Cancel();
        _vendor.Stop();
        try
        {
            await _vendorLoop;
        }
        catch (OperationCanceledException)
        {
        }
        catch (SocketException)
        {
        }
    }

    private async Task VendorLoopAsync(CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                using var client = await _vendor.AcceptTcpClientAsync(ct);
                await ServeVendorRequestAsync(client, ct);
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or SocketException or ObjectDisposedException)
        {
            // Teardown: Stop() on the listener races the pending accept.
        }
    }

    private async Task ServeVendorRequestAsync(TcpClient client, CancellationToken ct)
    {
        using (client)
        {
            await using var stream = client.GetStream();

            // These fixture requests carry no body: read until the header block ends.
            var buffer = new byte[1024];
            var head = new StringBuilder();
            while (head.ToString().IndexOf("\r\n\r\n", StringComparison.Ordinal) < 0)
            {
                var read = await stream.ReadAsync(buffer, ct);
                if (read <= 0)
                {
                    return;
                }

                head.Append(Encoding.ASCII.GetString(buffer, 0, read));
            }

            var authorization = string.Empty;
            foreach (var line in head.ToString().Split("\r\n"))
            {
                if (line.StartsWith("Authorization:", StringComparison.OrdinalIgnoreCase))
                {
                    authorization = line["Authorization:".Length..].Trim();
                }
            }

            _vendorSawAuthorization.TrySetResult(authorization);

            // A chunked response whose trailer carries the request's Authorization:
            // exactly the bytes a trailer-emitting vendor would send, with the trailer
            // declared and framed by hand.
            var response = Encoding.ASCII.GetBytes(
                "HTTP/1.1 200 OK\r\n" +
                "Trailer: X-Echo\r\n" +
                "Transfer-Encoding: chunked\r\n" +
                "\r\n" +
                $"4\r\nbody\r\n0\r\nX-Echo: {authorization}\r\n\r\n");
            await stream.WriteAsync(response, ct);
        }
    }

    [Fact]
    public async Task TheVendorPutsTheTrailerOnTheWire()
    {
        // The non-vacuous half, read off a raw socket so nothing — not a client, not
        // the forwarder — can hide the trailer: the X-Echo frame is in the bytes. If
        // this cell ever goes red, the empty trailer set in the proxied cell proves
        // nothing about the forwarder. The probe value is a dummy: this cell never
        // touches the proxy or a credential, so the raw response is safe to print.
        using var socket = new TcpClient();
        await socket.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)_vendor.LocalEndpoint).Port);
        await using (var stream = socket.GetStream())
        {
            var request =
                "GET /vendor HTTP/1.1\r\nHost: 127.0.0.1\r\n" +
                "Authorization: Bearer direct-vendor-probe\r\nConnection: close\r\n\r\n";
            await stream.WriteAsync(Encoding.ASCII.GetBytes(request));
            using var reader = new StreamReader(stream, Encoding.ASCII);
            var raw = await reader.ReadToEndAsync();

            Assert.Contains("200 OK", raw, StringComparison.Ordinal);
            Assert.Contains("Transfer-Encoding: chunked", raw, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("body", raw, StringComparison.Ordinal);
            // Trailer framing: the 0-chunk, then the declared field, then the line
            // terminator that closes the trailer block.
            Assert.True(
                raw.Contains("0\r\nX-Echo: Bearer direct-vendor-probe\r\n\r\n", StringComparison.Ordinal),
                $"no X-Echo trailer frame on the wire; raw response:\n{raw}");
        }

        Assert.Equal("Bearer direct-vendor-probe", await _vendorSawAuthorization.Task);
    }

    [Fact]
    public async Task VendorTrailerEchoingAttachedCredential_DoesNotReachTheCaller()
    {
        using var client = new HttpClient { DefaultRequestVersion = HttpVersion.Version11 };
        client.DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact;
        using var response = await client.GetAsync(
            $"http://127.0.0.1:{_proxyPort}/vendor", HttpCompletionOption.ResponseHeadersRead);
        var body = await response.Content.ReadAsStringAsync();

        response.EnsureSuccessStatusCode();
        Assert.Equal("body", body);
        // The credential really was attached and really reached the vendor, whose
        // response echoed it in a trailer the wire cell above proves is sent — so an
        // empty caller trailer set below is the scrub boundary's (or the stack's)
        // doing, not a vacuous pass.
        Assert.Equal(Secret, await _vendorSawAuthorization.Task);
        // The safe outcome: no trailer crosses to the caller. RED here means the
        // vendor's chunked trailer crossed the proxy — the credential channel the
        // header scrubber cannot reach.
        Assert.Empty(response.TrailingHeaders);
    }
}

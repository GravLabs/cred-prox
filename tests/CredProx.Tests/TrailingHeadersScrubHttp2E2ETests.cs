using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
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
using Xunit.Abstractions;
using Yarp.ReverseProxy.Configuration;

namespace CredProx.Tests;

/// <summary>
/// The HTTP/2 sibling of <see cref="TrailingHeadersScrubE2ETests"/>. On HTTP/1.1 the
/// caller transport cannot deliver a response trailer at all, so the caller that can
/// actually receive a vendor trailer is an HTTP/2 one — and that is the channel the
/// library itself must scrub, not one a host setting happens to close. The vendor is
/// the same raw loopback socket speaking HTTP/1.1 to the forwarder (which is what the
/// forwarder forwards trailers from); only the caller-facing listener and the caller
/// move to HTTP/2 with a loopback certificate.
/// </summary>
public sealed class TrailingHeadersScrubHttp2E2ETests : IAsyncLifetime
{
    private const string Secret = "vendor-h2-key-value";

    private readonly CancellationTokenSource _stop = new();
    private readonly TcpListener _vendor = new(IPAddress.Loopback, 0);
    private readonly TaskCompletionSource<string> _vendorSawAuthorization =
        new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly X509Certificate2 _cert = TestCertificates.CreateSelfSigned("loopback");
    private readonly IHost _proxy;
    private readonly int _proxyPort;
    private readonly Task _vendorLoop;
    private readonly ITestOutputHelper _output;

    public TrailingHeadersScrubHttp2E2ETests(ITestOutputHelper output)
    {
        _output = output;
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
            RouteId = "trailers-h2",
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
                web.UseKestrel(options => options.Listen(IPAddress.Loopback, 0, l =>
                {
                    l.Protocols = HttpProtocols.Http2;
                    l.UseHttps(_cert);
                }));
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

        _cert.Dispose();
    }

    [Fact]
    public async Task VendorTrailerEchoingAttachedCredential_OnHttp2Caller_NeverCarriesTheSecret()
    {
        using var handler = new SocketsHttpHandler
        {
            SslOptions =
            {
                RemoteCertificateValidationCallback = (_, remote, _, _) =>
                    remote is X509Certificate2 peer
                    && peer.GetCertHashString() == _cert.GetCertHashString(),
            },
        };
        using var client = new HttpClient(handler, disposeHandler: false)
        {
            DefaultRequestVersion = HttpVersion.Version20,
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        using var response = await client.GetAsync(
            $"https://127.0.0.1:{_proxyPort}/vendor", HttpCompletionOption.ResponseHeadersRead);
        var body = await response.Content.ReadAsStringAsync();
        response.EnsureSuccessStatusCode();
        Assert.Equal("body", body);

        // Non-vacuity: the credential really was attached and really reached the
        // vendor, whose chunked trailer echoed it (the wire cell in the HTTP/1.1
        // sibling proves that frame is on the vendor's wire).
        Assert.Equal(Secret, await _vendorSawAuthorization.Task);

        var echoed = new StringBuilder();
        foreach (var (name, values) in response.TrailingHeaders)
        {
            echoed.Append(name).Append(':').AppendJoin(';', values).Append(' ');
        }

        // Evidence either way: the RED log names the leaked value, and a GREEN with
        // an empty trailer set is distinguishable from a scrubbed one in the log.
        _output.WriteLine($"caller TrailingHeaders: [{echoed}]");

        // The credential must never cross to the caller in a trailer — the library
        // scrubs trailer fields exactly like response headers.
        Assert.DoesNotContain(Secret, echoed.ToString(), StringComparison.Ordinal);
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
            // exactly the bytes a trailer-emitting vendor would send, declared and
            // framed by hand — the same frame the HTTP/1.1 sibling reads off a raw
            // socket as proof it really goes out.
            var response = Encoding.ASCII.GetBytes(
                "HTTP/1.1 200 OK\r\n" +
                "Trailer: X-Echo\r\n" +
                "Transfer-Encoding: chunked\r\n" +
                "\r\n" +
                $"4\r\nbody\r\n0\r\nX-Echo: {authorization}\r\n\r\n");
            await stream.WriteAsync(response, ct);
        }
    }
}

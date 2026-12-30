using System.Net;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// A certificate <see cref="ClientCertificateLoader"/> produces must work for a real TLS
/// handshake, the way a connection's handler presents it, in every accepted shape. Loading is
/// not enough: on Windows the TLS stack (SChannel) can refuse a key that exists only in
/// memory, so this runs a Kestrel listener that requires a client certificate and checks
/// which certificate arrived.
/// </summary>
public sealed class ClientCertificateHandshakeTests : IDisposable
{
    private readonly X509Certificate2 _serverCertificate = TestCertificates.CreateSelfSigned("handshake-server");
    private readonly X509Certificate2 _clientSource = TestCertificates.CreateSelfSigned("handshake-client");
    private readonly IHost _server;
    private readonly int _port;

    public ClientCertificateHandshakeTests()
    {
        _server = new HostBuilder()
            .ConfigureWebHost(web =>
            {
                web.UseKestrel(o => o.Listen(IPAddress.Loopback, 0, l => l.UseHttps(https =>
                {
                    https.ServerCertificate = _serverCertificate;
                    https.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
                    https.AllowAnyClientCertificate();
                })));
                web.ConfigureLogging(l => l.ClearProviders());
                web.Configure(app => app.Run(ctx =>
                    ctx.Response.WriteAsync(ctx.Connection.ClientCertificate?.Thumbprint ?? "none")));
            })
            .Start();
        _port = new Uri(_server.Services.GetRequiredService<IServer>()
            .Features.Get<IServerAddressesFeature>()!.Addresses.First()).Port;
    }

    public static TheoryData<string> Shapes() => new() { "pfx", "pfx-password", "pem", "pem-crlf", "pem-encrypted" };

    [Theory]
    [MemberData(nameof(Shapes))]
    public async Task LoadedCertificate_IsPresentedInTheHandshake(string shape)
    {
        var (value, password) = shape switch
        {
            "pfx" => (TestCertificates.PfxBase64(_clientSource), null),
            "pfx-password" => (TestCertificates.PfxBase64(_clientSource, "p@ss"), "p@ss"),
            "pem" => (TestCertificates.PemBundle(_clientSource), null),
            "pem-crlf" => (TestCertificates.PemBundle(_clientSource).ReplaceLineEndings("\r\n"), null),
            _ => (TestCertificates.EncryptedPemBundle(_clientSource, "p@ss"), (string?)"p@ss"),
        };
        using var certificate = ClientCertificateLoader.Load(value, password, "handshake-cert");

        using var handler = new SocketsHttpHandler
        {
            SslOptions =
            {
                ClientCertificates = new X509Certificate2Collection(certificate),
                RemoteCertificateValidationCallback = (_, _, _, _) => true,
            },
        };
        using var client = new HttpClient(handler);

        var presented = await client.GetStringAsync($"https://127.0.0.1:{_port}/");

        Assert.Equal(_clientSource.Thumbprint, presented);
    }

    public void Dispose()
    {
        _server.Dispose();
        _serverCertificate.Dispose();
        _clientSource.Dispose();
    }
}

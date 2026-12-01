using Xunit;

namespace CredProx.SampleSmokes;

// The E3 MutualTls smoke, cell by cell — the same check the sample's old --smoke made,
// unchanged in meaning, driven from outside the sample against the same nginx.
// Filter with --filter Sample=MutualTls.
[Collection("MutualTls")]
public sealed class MutualTlsSmokeTests
{
    private readonly MutualTlsFixture _stub;

    public MutualTlsSmokeTests(MutualTlsFixture stub) => _stub = stub;

    [Fact]
    [Trait("Sample", "MutualTls")]
    public async Task Nginx_EchoesTheClientCertificateSubject()
    {
        // nginx requires a client certificate and echoes its subject: seeing the client
        // the sample generated proves the mTLS connection carried the key-per-file secret.
        var (status, body) = await _stub.GetRootAsync();

        Assert.Equal(200, status);
        Assert.Contains(MutualTlsFixture.ClientSubject, body, StringComparison.Ordinal);
    }

    [Fact]
    [Trait("Sample", "MutualTls")]
    public async Task ConnectionWithoutClientCert_IsRefused()
    {
        // The negative witness that keeps the echo cell from being vacuous: nginx
        // answers 400 to a TLS connection carrying no client certificate, so the
        // 200 above is granted only to a connection that presented the key-per-file
        // material — not because the listener admits anyone.
        Assert.Equal(400, await _stub.GetNginxWithoutClientCertAsync());
    }

    [Fact]
    [Trait("Sample", "MutualTls")]
    public async Task LiveRotation_PresentsTheNewSubjectWithoutRestart()
    {
        // The README rotation walkthrough as a cell. The host is never restarted:
        // rewriting the key-per-file bundle must reach new connections on its own.
        // This cell is RED against a Program.cs whose AddKeyPerFile lacks
        // reloadOnChange — the provider then never fires the change and the old
        // certificate is served forever (the F-11 regression guard).
        var (firstStatus, firstBody) = await _stub.GetRootAsync();
        Assert.Equal(200, firstStatus);
        Assert.Contains(MutualTlsFixture.ClientSubject, firstBody, StringComparison.Ordinal);

        try
        {
            await _stub.RotateClientCertificateAsync("client-beta");

            var body = firstBody;
            for (var attempt = 0;
                 attempt < 75 && !body.Contains(MutualTlsFixture.RotatedClientSubject, StringComparison.Ordinal);
                 attempt++)
            {
                (_, body) = await _stub.GetRootAsync();
                await Task.Delay(1000);
            }

            Assert.Contains(MutualTlsFixture.RotatedClientSubject, body, StringComparison.Ordinal);
        }
        finally
        {
            // Beta must never outlive this cell, whatever the assert above decided:
            // rotate back and give the echo one bounded wait to agree before the
            // collection's sibling cells ask for the alpha subject.
            await _stub.RotateClientCertificateAsync("client-alpha");
            var back = string.Empty;
            for (var attempt = 0;
                 attempt < 75 && !back.Contains(MutualTlsFixture.ClientSubject, StringComparison.Ordinal);
                 attempt++)
            {
                (_, back) = await _stub.GetRootAsync();
                await Task.Delay(1000);
            }
        }
    }
}

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// Windows-only unit check for the client certificate loader: on Windows the PEM path
/// must hand back a certificate whose key SChannel can use for client authentication —
/// persisted in the user's key store, not the ephemeral CNG key CreateFromPem gives.
/// The handshake tests are the full regression (they fail on Windows without the fix);
/// this is the cheap unit-level witness that runs wherever Windows CI runs it.
/// </summary>
public sealed class ClientCertificateLoaderWindowsTests
{
    [WindowsOnlyFact]
    public void PemCertificate_HasAPersistedUsableKey()
    {
        using var source = TestCertificates.CreateSelfSigned("win-pem-client");
        var bundle = TestCertificates.PemBundle(source);

        using var certificate = ClientCertificateLoader.Load(bundle, null, "win-pem-client");

        Assert.True(certificate.HasPrivateKey);

        // The key must sign and verify: a usable key, not a placeholder. (It is not
        // exported: the round-tripped key is correctly not exportable, and exporting
        // it here would test the wrong thing.)
        using var rsa = certificate.GetRSAPrivateKey();
        using var ecdsa = certificate.GetECDsaPrivateKey();
        Assert.True(rsa is not null || ecdsa is not null);
        var data = "credprox"u8.ToArray();
        if (rsa is not null)
        {
            var signature = rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            Assert.True(rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        }
        else
        {
            var signature = ecdsa!.SignData(data, HashAlgorithmName.SHA256);
            Assert.True(ecdsa.VerifyData(data, signature, HashAlgorithmName.SHA256));
        }

        // And it must not be ephemeral: SChannel cannot authenticate with an ephemeral
        // CNG key, which is the whole point of the user-store round-trip.
        if (rsa is System.Security.Cryptography.RSACng rsaCng)
        {
            Assert.False(rsaCng.Key.IsEphemeral);
        }

        if (ecdsa is System.Security.Cryptography.ECDsaCng ecdsaCng)
        {
            Assert.False(ecdsaCng.Key.IsEphemeral);
        }
    }
}
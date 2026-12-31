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

        // The key must survive a second PFX export and re-import through the user key
        // store, the way SChannel's credential acquisition takes it.
        var pfx = certificate.Export(X509ContentType.Pfx);
        using var reimported = X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.UserKeySet);
        Assert.True(reimported.HasPrivateKey);

        // And it must sign: a usable key, not a placeholder.
        using var rsa = certificate.GetRSAPrivateKey();
        Assert.NotNull(rsa);
        var data = "credprox"u8.ToArray();
        var signature = rsa!.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        Assert.True(rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
    }
}
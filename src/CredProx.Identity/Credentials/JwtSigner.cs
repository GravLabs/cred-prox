using System.Buffers.Text;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace CredProx;

/// <summary>
/// A minimal JWT writer for assertion minting: base64url header and payload, signed with
/// RSA (PKCS#1 or PSS) or ECDSA P-256. Deliberately not a general JWT library — the
/// assertion shape is fixed by <see cref="JwtAssertionOptions"/> and the dependency stays
/// inside <c>System.Security.Cryptography</c>.
/// </summary>
internal static class JwtSigner
{
    public static string Sign(
        JwtAssertionAlgorithm algorithm,
        string keyMaterial,
        bool useCertificate,
        string? certificatePassword,
        string? keyId,
        IReadOnlyDictionary<string, object> payload)
    {
        // One load serves both the header thumbprints and the signing key.
        using var cert = useCertificate ? LoadCertificate(keyMaterial, certificatePassword) : null;
        var header = new Dictionary<string, string>
        {
            ["alg"] = algorithm.ToString(),
            ["typ"] = "JWT",
        };
        if (cert is not null)
        {
            // RFC 7515 §4.1.7 and §4.1.8: the thumbprints are of the certificate's DER
            // bytes, which is how Entra matches the assertion to the registered
            // certificate. A bare private key has no certificate, so it carries none; the
            // configured key material never reaches the header in any form.
            header["x5t"] = Base64Url.EncodeToString(cert.GetCertHash());
            header["x5t#S256"] = Base64Url.EncodeToString(cert.GetCertHash(HashAlgorithmName.SHA256));
        }

        if (keyId is not null)
        {
            header["kid"] = keyId;
        }

        var signingInput = Base64Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(header)) + "." +
            Base64Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(payload));
        var inputBytes = Encoding.ASCII.GetBytes(signingInput);

        byte[] signature = algorithm switch
        {
            JwtAssertionAlgorithm.RS256 => SignRsa(keyMaterial, cert, inputBytes, RSASignaturePadding.Pkcs1),
            JwtAssertionAlgorithm.PS256 => SignRsa(keyMaterial, cert, inputBytes, RSASignaturePadding.Pss),
            JwtAssertionAlgorithm.ES256 => SignEcdsa(keyMaterial, cert, inputBytes),
            _ => throw new InvalidOperationException($"Unsupported JWT assertion algorithm '{algorithm}'."),
        };

        return signingInput + "." + Base64Url.EncodeToString(signature);
    }

    private static byte[] SignRsa(
        string keyMaterial,
        X509Certificate2? cert,
        byte[] input,
        RSASignaturePadding padding)
    {
        using var rsa = cert is not null
            ? cert.GetRSAPrivateKey() ?? throw new InvalidOperationException(
                "The signing certificate has no RSA private key.")
            : ImportRsa(keyMaterial);
        return rsa.SignData(input, HashAlgorithmName.SHA256, padding);
    }

    private static byte[] SignEcdsa(string keyMaterial, X509Certificate2? cert, byte[] input)
    {
        using var ecdsa = cert is not null
            ? cert.GetECDsaPrivateKey() ?? throw new InvalidOperationException(
                "The signing certificate has no ECDSA private key.")
            : ImportEcdsa(keyMaterial);
        return ecdsa.SignData(input, HashAlgorithmName.SHA256);
    }

    private static RSA ImportRsa(string pem)
    {
        var rsa = RSA.Create();
        try
        {
            rsa.ImportFromPem(pem);
            return rsa;
        }
        catch
        {
            // The caller never receives the key when the import fails, so release it here.
            rsa.Dispose();
            throw;
        }
    }

    private static ECDsa ImportEcdsa(string pem)
    {
        var ecdsa = ECDsa.Create();
        try
        {
            ecdsa.ImportFromPem(pem);
            return ecdsa;
        }
        catch
        {
            // The caller never receives the key when the import fails, so release it here.
            ecdsa.Dispose();
            throw;
        }
    }

    // On Windows the default flags persist the private key to disk on every load;
    // EphemeralKeySet keeps it in memory. macOS does not support EphemeralKeySet, and on
    // Linux the default already keeps the key in memory.
    private static readonly X509KeyStorageFlags KeyStorageFlags = OperatingSystem.IsWindows()
        ? X509KeyStorageFlags.EphemeralKeySet
        : X509KeyStorageFlags.DefaultKeySet;

    private static X509Certificate2 LoadCertificate(string base64Pkcs12, string? password)
    {
        try
        {
            return X509CertificateLoader.LoadPkcs12(Convert.FromBase64String(base64Pkcs12), password, KeyStorageFlags);
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException)
        {
            // FormatException (material is not Base-64 at all) must not reach the
            // operator raw while a loadable-shape failure is wrapped:
            // both mean 'the configured certificate material cannot be used'.
            throw new InvalidOperationException("The signing certificate could not be loaded.", ex);
        }
    }
}

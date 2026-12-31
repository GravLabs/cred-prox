using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography.X509Certificates;

namespace CredProx;

/// <summary>
/// A client certificate instance shared by every cluster client that presents it. Each
/// presenting client's chain holds one lease; the certificate is disposed when the last
/// lease is released, so a cluster retiring after a certificate-changing reload never
/// tears the certificate out from under another cluster that still presents it.
/// </summary>
[Experimental("CREDPROX001")]
internal sealed class CertificateLease
{
    private readonly object _gate = new();
    private int _count;

    /// <summary>Creates the lease for <paramref name="certificate"/>.</summary>
    public CertificateLease(X509Certificate2 certificate) => Certificate = certificate;

    /// <summary>The shared certificate instance.</summary>
    public X509Certificate2 Certificate { get; }

    /// <summary>Takes one more presenting client.</summary>
    public void Retain()
    {
        lock (_gate)
        {
            _count++;
        }
    }

    /// <summary>
    /// Releases one presenting client; disposes the certificate when the last one goes.
    /// </summary>
    public void Release()
    {
        lock (_gate)
        {
            if (--_count == 0)
            {
                Certificate.Dispose();
            }
        }
    }
}
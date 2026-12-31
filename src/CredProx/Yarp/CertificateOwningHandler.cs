using System.Diagnostics.CodeAnalysis;
using System.Net.Http;

namespace CredProx;

/// <summary>
/// The innermost handler of a cluster's chain: holds one <see cref="CertificateLease"/> on
/// the cluster's shared client certificate and releases it when the chain is disposed. YARP
/// retires a cluster's client lazily — the replaced <see cref="HttpClient"/> is disposed when
/// the next request to the cluster rebuilds it — so by the time this handler is disposed no
/// request on it is in flight, and a handshake that completed never needs the certificate
/// object again (SChannel and OpenSSL hold their own key handle from credential acquisition
/// onward). The lease disposes the certificate only when the last presenting cluster retires,
/// so on Windows the replaced certificate's key leaves the user's key store at that point
/// instead of waiting for garbage collection, and a certificate shared by several clusters
/// survives until all of them are done with it.
/// </summary>
[Experimental("CREDPROX001")]
internal sealed class CertificateOwningHandler : DelegatingHandler
{
    private readonly CertificateLease _lease;

    /// <summary>Wraps <paramref name="inner"/>, taking one lease on <paramref name="lease"/>.</summary>
    public CertificateOwningHandler(HttpMessageHandler inner, CertificateLease lease)
        : base(inner)
    {
        ArgumentNullException.ThrowIfNull(inner);
        ArgumentNullException.ThrowIfNull(lease);
        _lease = lease;
    }

    /// <inheritdoc />
    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _lease.Release();
        }

        base.Dispose(disposing);
    }
}
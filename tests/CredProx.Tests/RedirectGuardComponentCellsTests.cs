// Every existing live driver fires BOTH guard terms at once (a real redirect rewrites the
// request AND moves the stamp), so these cells drive each term alone: stamp-only responses
// varying one address component, and a rewrite-only send.
using System.Net;
using CredProx;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// Per-component cells for the redirect-refusing handler, once per refusal wording:
/// stamp-only responses (request NOT rewritten) varying ONE URI component, and a
/// rewrite-only SendAsync shape (URI rewritten in place, response stamped with the
/// ORIGINAL configured URI).
/// </summary>
public sealed class RedirectGuardComponentCellsTests
{
    public sealed class GuardCopy(string name, string refusalMessage, string refusalPhrase)
    {
        // xUnit MemberData rows are non-serializable; the name keeps theory display names readable.
        public override string ToString() => name;

        // Per-handler fragment of the refusal text: the caller-token handler words its refusal
        // differently from the credential clients.
        public string RefusalPhrase { get; } = refusalPhrase;

        public bool EndsElsewhere(HttpResponseMessage response, Uri configured) =>
            RedirectGuardRules.EndsElsewhere(response, configured);

        public bool WasRedirected(HttpRequestMessage request, Uri configured) =>
            RedirectGuardRules.WasRedirected(request, configured);

        public HttpMessageHandler NewWrappedInner(HttpMessageHandler inner) =>
            new RedirectRefusingHandler(refusalMessage) { InnerHandler = inner };
    }

    private static readonly GuardCopy CallerGuard = new(
        "CallerTokenBackchannel",
        CallerTokenBackchannelPostConfigure.RedirectRefusal,
        "answered from another address");

    private static readonly GuardCopy CredentialGuard = new(
        "CredentialClient",
        RedirectRefusingHandler.CredentialRefusal,
        "credential endpoint redirected");

    private static HttpResponseMessage EndedAt(string finalUri) =>
        new(HttpStatusCode.OK) { RequestMessage = new HttpRequestMessage(HttpMethod.Get, finalUri) };

    // - stamp-only per-component cells ----
    // Configured base: http://127.0.0.1:9/t — vary exactly ONE component per cell.

    public static TheoryData<GuardCopy> BothGuards => new() { CallerGuard, CredentialGuard };

    [Theory]
    [MemberData(nameof(BothGuards))]
    public void WasRedirected_NullConfigured_IsFalse(GuardCopy guard)
    {
        // kills the Equality mutant 'configured is not null' -> 'configured is null': with the flip
        // the comparison runs for a null configured address and an ordinary request reads as
        // redirected. No existing cell drives a null configured through WasRedirected — the
        // coverage-flip matrix named this as the never-firing arm (both guards stayed 2/4).
        var request = new HttpRequestMessage(HttpMethod.Get, "http://127.0.0.1:9/t");

        Assert.False(guard.WasRedirected(request, null!));
    }

    [Theory]
    [MemberData(nameof(BothGuards))]
    public void StampOnly_DifferentScheme_Elsewhere(GuardCopy guard) =>
        Assert.True(guard.EndsElsewhere(EndedAt("https://127.0.0.1:9/t"), new Uri("http://127.0.0.1:9/t")));

    [Theory]
    [MemberData(nameof(BothGuards))]
    public void StampOnly_DifferentHost_Elsewhere(GuardCopy guard) =>
        Assert.True(guard.EndsElsewhere(EndedAt("http://localhost:9/t"), new Uri("http://127.0.0.1:9/t")));

    [Theory]
    [MemberData(nameof(BothGuards))]
    public void StampOnly_DifferentPort_Elsewhere(GuardCopy guard) =>
        Assert.True(guard.EndsElsewhere(EndedAt("http://127.0.0.1:10/t"), new Uri("http://127.0.0.1:9/t")));

    [Theory]
    [MemberData(nameof(BothGuards))]
    public void StampOnly_DifferentPath_Elsewhere(GuardCopy guard) =>
        Assert.True(guard.EndsElsewhere(EndedAt("http://127.0.0.1:9/other"), new Uri("http://127.0.0.1:9/t")));

    [Theory]
    [MemberData(nameof(BothGuards))]
    public void StampOnly_SameAddress_DifferentQuery_EndedAt(GuardCopy guard) =>
        Assert.False(guard.EndsElsewhere(EndedAt("http://127.0.0.1:9/t?x=1"), new Uri("http://127.0.0.1:9/t")));

    [Theory]
    [MemberData(nameof(BothGuards))]
    public void StampOnly_UrlCaseOnly_EndedAt(GuardCopy guard) =>
        // path comparison is Ordinal — case differs => elsewhere; pins the Ordinal choice
        Assert.True(guard.EndsElsewhere(EndedAt("http://127.0.0.1:9/T"), new Uri("http://127.0.0.1:9/t")));

    [Theory]
    [MemberData(nameof(BothGuards))]
    public void NoStamp_IsAcceptedOnThatTermAlone(GuardCopy guard) =>
        Assert.False(guard.EndsElsewhere(new HttpResponseMessage(HttpStatusCode.OK), new Uri("http://127.0.0.1:9/t")));

    // - rewrite-only term, statics ----

    [Theory]
    [MemberData(nameof(BothGuards))]
    public void RewriteOnly_UriChangedInPlace_CountsAsRedirected(GuardCopy guard)
    {
        var configured = new Uri("http://127.0.0.1:9/t");
        var request = new HttpRequestMessage(HttpMethod.Get, "http://evil.example/t");
        Assert.True(guard.WasRedirected(request, configured));
    }

    // - SendAsync wrapper shapes: fire EXACTLY ONE term (kills the ||-vs-&& survivor) ----

    private sealed class StampOnlyInner(string finalUri) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken) =>
            // request NOT rewritten; response admits another address (forwarding proxy shape)
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                RequestMessage = new HttpRequestMessage(HttpMethod.Get, finalUri),
            });
    }

    private sealed class RewriteOnlyInner(string finalUri) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            // BCL-follow shape: same request object rewritten in place, response stamped
            // with the ORIGINAL configured request (the documented evasion limit shape on the
            // stamp term, refused by the rewrite term alone)
            var originalUri = request.RequestUri!;
            request.RequestUri = new Uri(finalUri);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                RequestMessage = new HttpRequestMessage(HttpMethod.Get, originalUri),
            });
        }
    }

    [Theory]
    [MemberData(nameof(BothGuards))]
    public async Task SendAsync_StampOnly_Refused(GuardCopy guard)
    {
        using var inner = new StampOnlyInner("http://evil.example/t");
        using var wrapped = guard.NewWrappedInner(inner);
        using var invoker = new HttpMessageInvoker(wrapped);

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            invoker.SendAsync(new HttpRequestMessage(HttpMethod.Get, "http://127.0.0.1:9/t"), default));
        Assert.Contains(guard.RefusalPhrase, ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(BothGuards))]
    public async Task SendAsync_RewriteOnly_Refused(GuardCopy guard)
    {
        using var inner = new RewriteOnlyInner("http://evil.example/t");
        using var wrapped = guard.NewWrappedInner(inner);
        using var invoker = new HttpMessageInvoker(wrapped);

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            invoker.SendAsync(new HttpRequestMessage(HttpMethod.Get, "http://127.0.0.1:9/t"), default));
        Assert.Contains(guard.RefusalPhrase, ex.Message, StringComparison.Ordinal);
    }

    // - security pass: disposal at refusal + per-copy message tail bytes ----

    private sealed class DisposalTrackingInner(string finalUri) : HttpMessageHandler
    {
        public bool ResponseDisposed { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult<HttpResponseMessage>(new TrackedResponse(
                finalUri, () => ResponseDisposed = true));
    }

    private sealed class TrackedResponse : HttpResponseMessage
    {
        private readonly Action _onDispose;

        public TrackedResponse(string stampedUri, Action onDispose) : base(HttpStatusCode.OK)
        {
            _onDispose = onDispose;
            RequestMessage = new HttpRequestMessage(HttpMethod.Get, stampedUri);
        }

        protected override void Dispose(bool disposing)
        {
            _onDispose();
            base.Dispose(disposing);
        }
    }

    // A refused response is released before the refusal is thrown, not leaked.
    [Theory]
    [MemberData(nameof(BothGuards))]
    public async Task SendAsync_Refused_DisposesTheResponseBeforeThrowing(GuardCopy guard)
    {
        using var inner = new DisposalTrackingInner("http://evil.example/t");
        using var wrapped = guard.NewWrappedInner(inner);
        using var invoker = new HttpMessageInvoker(wrapped);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            invoker.SendAsync(new HttpRequestMessage(HttpMethod.Get, "http://127.0.0.1:9/t"), default));
        Assert.True(inner.ResponseDisposed,
            $"{guard} threw the refusal without disposing the refused response");
    }

    // Tail bytes of each refusal wording: EndsWith on the exact final literal pins the whole
    // message, which a Contains on a phrase cannot.
    public static TheoryData<GuardCopy, string> CopyMessageTails => new()
    {
        { CallerGuard, "follows redirects for caller-token validation." },
        { CredentialGuard, "redirects for credential acquisition." },
    };

    [Theory]
    [MemberData(nameof(CopyMessageTails))]
    public async Task SendAsync_RefusalMessage_PerCopyTailBytes(GuardCopy guard, string tail)
    {
        using var inner = new StampOnlyInner("http://evil.example/t");
        using var wrapped = guard.NewWrappedInner(inner);
        using var invoker = new HttpMessageInvoker(wrapped);

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            invoker.SendAsync(new HttpRequestMessage(HttpMethod.Get, "http://127.0.0.1:9/t"), default));
        Assert.EndsWith(tail, ex.Message, StringComparison.Ordinal);
    }
}

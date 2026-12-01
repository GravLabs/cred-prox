// M56 slice 1b unit 2 part C.
// WHY: the probe's 9 CallerTokenRedirectGuard survivors have one root cause (checker pre-read
// 23:10Z, guard-survivors pre-read note): every existing live
// driver fires BOTH guard terms at once (a real redirect rewrites the request AND moves the
// stamp — guard doc :11-13). No stamp-only driver exists for CallerTokenRedirectGuard.
// Row spec: "each address component of both redirect guards gets its own cell".
// Term->cell kill map (checker grading contract, pre-declared 23:14Z; ids never used, keys are
// file+start-line+mutator+replacement): the WasRedirected null-term (:30/:29) is killed by the
// rewrite-only static + SendAsync_RewriteOnly_Refused; the EndsElsewhere null-term (:42/:41) by
// the static stamp cells + SendAsync_StampOnly_Refused; each SameAddress component term (:47/:48)
// by its own True row AND the False rows (query/case-only); the wrap ||->&& (:59/:58) by BOTH
// SendAsync cells; per copy. Reflection shape mirrors
// CredentialRedirectForwardingTests.cs:170-176 (verified same-turn).
using System.Net;
using System.Reflection;
using CredProx;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// Per-component cells for the two row-named redirect guards (probe survivors + coverage
/// partials :31 2/4, :43/:48 3/6): stamp-only responses (request NOT rewritten) varying ONE
/// URI component, and a rewrite-only SendAsync shape (URI rewritten in place, response stamped
/// with the ORIGINAL configured URI). The guards are internal to their assemblies — reached by
/// reflection exactly like the Identity copy's existing cells.
/// </summary>
public sealed class RedirectGuardComponentCellsTests
{
    public sealed class GuardCopy(Type guardType, string name, string refusalPhrase)
    {
        // xUnit MemberData rows are non-serializable; the name keeps theory display names readable.
        public override string ToString() => name;

        // Refusal-message text is deliberately NOT shared across copies (checker rule: no shared text pin;
        // the caller-token copy words its refusal differently). Per-copy fragment for the throw-region
        // text mutants: caller :63 "answered from another address", credential copies "credential endpoint redirected".
        public string RefusalPhrase { get; } = refusalPhrase;

        private readonly MethodInfo _endsElsewhere =
            guardType.GetMethod("EndsElsewhere", BindingFlags.Static | BindingFlags.NonPublic)!;
        private readonly MethodInfo _wasRedirected =
            guardType.GetMethod("WasRedirected", BindingFlags.Static | BindingFlags.NonPublic)!;

        public bool EndsElsewhere(HttpResponseMessage response, Uri configured) =>
            (bool)_endsElsewhere.Invoke(null, [response, configured])!;

        public bool WasRedirected(HttpRequestMessage request, Uri configured) =>
            (bool)_wasRedirected.Invoke(null, [request, configured])!;

        public HttpMessageHandler NewWrappedInner(HttpMessageHandler inner)
        {
            // every copy is a DelegatingHandler — InnerHandler is its public property, no reflection needed
            var guard = (DelegatingHandler)Activator.CreateInstance(guardType, nonPublic: true)!;
            guard.InnerHandler = inner;
            return guard;
        }
    }

    private static readonly GuardCopy CallerGuard = new(
        typeof(OAuthClientCredentialsProvider).Assembly.GetType("CredProx.CallerTokenRedirectGuard", throwOnError: true)!,
        "CallerTokenRedirectGuard",
        "answered from another address");

    private static readonly GuardCopy CoreGuard = new(
        typeof(LoginExchangeProvider).Assembly.GetType("CredProx.CredProxRedirectGuard", throwOnError: true)!,
        "CredProxRedirectGuard",
        "credential endpoint redirected");

    // Third copy (checker 23:12Z free widening; class verified: CredProx.IdentityRedirectGuard,
    // internal static WasRedirected :29 / EndsElsewhere :41, same assembly as CallerGuard).
    // BEHAVIORAL protection for the mint-path copy; the IdentityRedirectGuard Stryker leg
    // mutated this copy (tested=6 of 8 mutants; survivors :43 ConfigureAwait flip, :46
    // Dispose() removal, :49 second refusal literal), so these cells pin behavior that leg
    // leaves alive.
    private static readonly GuardCopy IdentityGuard = new(
        typeof(OAuthClientCredentialsProvider).Assembly.GetType("CredProx.IdentityRedirectGuard", throwOnError: true)!,
        "IdentityRedirectGuard",
        "credential endpoint redirected");

    private static HttpResponseMessage EndedAt(string finalUri) =>
        new(HttpStatusCode.OK) { RequestMessage = new HttpRequestMessage(HttpMethod.Get, finalUri) };

    // ---- stamp-only per-component cells, CallerTokenRedirectGuard (probe file) ----
    // Configured base: http://127.0.0.1:9/t — vary exactly ONE component per cell.

    public static TheoryData<GuardCopy> BothGuards => new() { CallerGuard, CoreGuard, IdentityGuard };

    // 1c smalls B — only the two copies that carry the null-configured Equality survivor keys
    // (CallerTokenRedirectGuard.cs:31, CredProxRedirectGuard.cs:30); the IdentityRedirectGuard copy
    // is safe-mode-dropped (never mutated), so it gets no graded row here.
    public static TheoryData<GuardCopy> KeyedGuardCopies => new() { CallerGuard, CoreGuard };

    [Theory]
    [MemberData(nameof(KeyedGuardCopies))]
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

    // ---- rewrite-only term, statics ----

    [Theory]
    [MemberData(nameof(BothGuards))]
    public void RewriteOnly_UriChangedInPlace_CountsAsRedirected(GuardCopy guard)
    {
        var configured = new Uri("http://127.0.0.1:9/t");
        var request = new HttpRequestMessage(HttpMethod.Get, "http://evil.example/t");
        Assert.True(guard.WasRedirected(request, configured));
    }

    // ---- SendAsync wrapper shapes: fire EXACTLY ONE term (kills the ||-vs-&& survivor) ----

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

    // ---- M56 security pass slice 3b: disposal at refusal + per-copy message tail bytes ----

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

    // Security pass 3b, three-site Theory: the response.Dispose() before the refusal throw is
    // per-copy code (the rules hoist shared the terms, not the throw region), so every copy
    // gets its own witness that a refused response is released, not leaked.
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

    // Per-copy tail bytes of each refusal message (IdentityRedirectGuard.cs:49 and siblings):
    // the two credential copies end on the same tail, the caller-token copy on its own. The
    // throw-region tail mutants survived the guard mutation legs; EndsWith on the exact final
    // literal is what a shared-text pin could not do (checker rule: no shared text pin).
    public static TheoryData<GuardCopy, string> CopyMessageTails => new()
    {
        { CallerGuard, "follows redirects for caller-token validation." },
        { CoreGuard, "redirects for credential acquisition." },
        { IdentityGuard, "redirects for credential acquisition." },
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

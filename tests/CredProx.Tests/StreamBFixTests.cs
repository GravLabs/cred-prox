using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CredProx;
using CredProx.Abstractions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Xunit;
namespace CredProx.Tests;
/// <summary>
/// One test per credentials, tokens and scrubbing stream fix, each written to fail
/// against the code before the fix: the exchange cache key carries the inbound
/// client and scopes, the token clients keep no cookie jar, the refresh pre-buffer
/// and the resilience buffer stay inside the aggregate bound, the default
/// TryInvalidate is conservative, the HMAC signature rides the scrubber, the
/// rejection text names the header only, a non-JSON vendor body is never parsed,
/// and a _method override never travels on a credentialed route.
/// </summary>
public sealed class StreamBFixTests
{
    private const string Issuer = "https://idp.example/tenant";
    private const string Audience = "api://credprox";
    private const string JwksUrl = "https://idp.example/jwks";
    private const string TokenUrl = "https://idp.example/token";
    private static readonly RSA Rsa = RSA.Create(2048);
    private static string IssueToken(string? azp, string subject = "user-1") =>
        new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = Issuer,
            Audience = Audience,
            NotBefore = DateTimeOffset.UtcNow.AddMinutes(-1).UtcDateTime,
            Expires = DateTimeOffset.UtcNow.AddMinutes(5).UtcDateTime,
            SigningCredentials = new SigningCredentials(
                new RsaSecurityKey(Rsa), SecurityAlgorithms.RsaSha256),
            Claims = azp is null
                ? new Dictionary<string, object> { ["sub"] = subject }
                : new Dictionary<string, object> { ["sub"] = subject, ["azp"] = azp },
        });
    private static string JwksJson()
    {
        var parameters = Rsa.ExportParameters(false);
        var modulus = Convert.ToBase64String(parameters.Modulus!);
        var exponent = Convert.ToBase64String(parameters.Exponent!);
        return $$"""{"keys":[{"kty":"RSA","use":"sig","kid":"k1","n":"{{modulus}}","e":"{{exponent}}"}]}""";
    }
    private static TokenExchangeOptions ExchangeOptions() => new()
    {
        Mode = TokenExchangeMode.Rfc8693,
        Issuer = Issuer,
        JwksUri = JwksUrl,
        InboundAudience = Audience,
        TokenEndpoint = TokenUrl,
        ClientId = "cid",
        ClientSecret = "csec",
    };
    private static (TokenExchangeProvider Provider, StubHttpHandler Handler) CreateProvider()
    {
        var handler = new StubHttpHandler((req, _) => req.RequestUri!.AbsolutePath.Contains("/jwks")
            ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(JwksJson()) }
            : new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"access_token":"down-tok","expires_in":300}"""),
            });
        var cache = new InMemoryTokenCache(
            Options.Create(new TokenCacheOptions()), new FakeTimeProvider());
        return (new TokenExchangeProvider(cache, new StubHttpClientFactory(handler), new FakeTimeProvider()), handler);
    }
    private static int ExchangeCalls(StubHttpHandler handler) =>
        handler.Requests.Count(r => r.RequestUri!.AbsolutePath.Contains("/token"));
    // #3: the exchange cache key carries the inbound client and scopes.
    [Fact]
    public async Task ExchangeCacheKey_IncludesClientAndScopes()
    {
        var (provider, handler) = CreateProvider();
        var first = new CredentialRequestContext
        {
            CredentialName = "test", Partition = "p1", InboundToken = IssueToken("client-a"),
        };
        var second = new CredentialRequestContext
        {
            CredentialName = "test", Partition = "p1", InboundToken = IssueToken("client-b"),
        };
        await provider.GetCredentialAsync(ExchangeOptions(), TestSecrets.AccessorFor([]), first, default);
        await provider.GetCredentialAsync(ExchangeOptions(), TestSecrets.AccessorFor([]), second, default);
        Assert.Equal(2, ExchangeCalls(handler));
    }
    // #5: the token clients keep no cookie jar across credentials or partitions.
    [Fact]
    public void TokenClient_HandlerDisablesCookies()
    {
        var services = new ServiceCollection();
        services.AddCredProxTokenClient();
        using var provider = services.BuildServiceProvider();
        var client = provider.GetRequiredService<IHttpClientFactory>()
            .CreateClient(CredProxHttpClientNames.TokenClient);
        var invoker = typeof(System.Net.Http.HttpMessageInvoker);
        var field = invoker.GetField("_handler", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!;
        HttpMessageHandler? handler = (HttpMessageHandler?)field.GetValue(client);
        while (handler is not null and not SocketsHttpHandler)
        {
            handler = handler switch
            {
                DelegatingHandler d => d.InnerHandler,
                _ => null,
            };
        }
        var sockets = Assert.IsType<SocketsHttpHandler>(handler);
        Assert.False(sockets.UseCookies);
    }
    // #6: the refresh pre-buffer stays inside the aggregate bound.
    [Fact]
    public async Task RefreshPreBuffer_CappedByAggregateBound()
    {
        static TokenRefreshHandler Handler(long aggregateMax, StubHttpHandler inner)
        {
            var tokens = new Queue<string>(["token-1", "token-2"]);
            return new TokenRefreshHandler(
                _ => new TokenRefreshTargets(
                    _ => ValueTask.FromResult(tokens.Dequeue()),
                    () => true,
                    (request, token) => request.Headers.Add("Authorization", $"Bearer {token}")),
                new RefreshOn401Options { MaxRetriedBodyBytes = 1024, RetryNonIdempotent = true },
                aggregateMax)
            {
                InnerHandler = inner,
            };
        }
        static StubHttpHandler BodySensitive() => new StubHttpHandler((req, index) =>
        {
            // The first request consumes the stream; the retry only sees a body when
            // the handler buffered a copy, so an unbuffered retry arrives empty.
            var body = req.Content?.ReadAsStringAsync().Result ?? "";
            return index == 0
                ? new HttpResponseMessage(HttpStatusCode.Unauthorized)
                : new HttpResponseMessage(body.Length == 0
                    ? HttpStatusCode.BadRequest
                    : HttpStatusCode.OK);
        });
        // A stream content is consumed by the first read: only a buffered copy can
        // answer the retry with a body.
        var buffered = new HttpClient(Handler(0, BodySensitive()));
        var bufferedResponse = await buffered.PostAsync(
            "https://vendor.example/api",
            new StreamContent(new MemoryStream(Encoding.UTF8.GetBytes("12345678"))));
        Assert.Equal(HttpStatusCode.OK, bufferedResponse.StatusCode);
        var inner = BodySensitive();
        var unbuffered = new HttpClient(Handler(4, inner));
        var unbufferedResponse = await unbuffered.PostAsync(
            "https://vendor.example/api",
            new StreamContent(new MemoryStream(Encoding.UTF8.GetBytes("12345678"))));
        // Over the aggregate bound the body is never buffered and never retried: the
        // first 401 goes back to the caller with exactly one request on the wire.
        Assert.Equal(HttpStatusCode.Unauthorized, unbufferedResponse.StatusCode);
        Assert.Single(inner.Requests);
    }
    // #8: the default TryInvalidate is conservative.
    [Fact]
    public async Task TryInvalidateDefault_IsConservative()
    {
        var cache = new MinimalCache();
        Assert.False(((ITokenCache)cache).TryInvalidate("cred", null, "value", TimeSpan.FromSeconds(1)));
        await cache.GetTokenAsync(
            "cred", null, _ => ValueTask.FromResult(("tok", DateTimeOffset.UtcNow)), default);
    }
    private sealed class MinimalCache : ITokenCache
    {
        public async ValueTask<string> GetTokenAsync(
            string credential,
            string? partition,
            Func<CancellationToken, ValueTask<(string Value, DateTimeOffset ExpiresAt)>> factory,
            CancellationToken cancellationToken) =>
            (await factory(cancellationToken).ConfigureAwait(false)).Value;
        public void Invalidate(string credential, string? partition)
        {
        }
    }
    // #11: the HMAC signature rides the scrubber.
    [Fact]
    public async Task Signature_IsRegisteredForScrubbing()
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection([
            new KeyValuePair<string, string?>("CredProx:Credentials:signer:Type", "Hmac"),
            new KeyValuePair<string, string?>("CredProx:Credentials:signer:Secret", "secret:hmac-key"),
            new KeyValuePair<string, string?>("CredProx:Credentials:signer:SignatureHeader", "X-Signature"),
            new KeyValuePair<string, string?>("CredProx:Credentials:signer:Components:0", "method"),
            new KeyValuePair<string, string?>("CredProx:Credentials:signer:Components:1", "path"),
            new KeyValuePair<string, string?>("CredProx:Credentials:signer:Components:2", "timestamp"),
            new KeyValuePair<string, string?>("CredProx:Credentials:signer:Components:3", "bodyHash"),
            new KeyValuePair<string, string?>("CredProx:Credentials:signer:BufferBody", "true"),
            new KeyValuePair<string, string?>("CredProx:Secrets:hmac-key", "the-key"),
        ]).Build();
        var services = new ServiceCollection();
        services.AddCredProxTokenCache();
        services.AddCredProxConfigurationSecrets(configuration);
        services.AddCredProxBuiltInCredentials();
        services.AddCredProxHmac();
        services.AddCredProxCredentials(configuration);
        using var provider = services.BuildServiceProvider();
        var feature = new HmacSignFeature(
            provider.GetRequiredService<CredentialRegistryProvider>(),
            new FakeTimeProvider(DateTimeOffset.UtcNow),
            NullLogger<HmacSignFeature>.Instance);
        var context = M4Contexts.Create(out var proxyRequest, new() { [CredProxMetadata.Credential] = "signer" });
        await feature.ApplyAsync(context, default);
        var signature = Assert.Single(proxyRequest.Headers.GetValues("X-Signature"));
        Assert.Contains(signature, CredProxInjectedSecrets.GetOrCreate(context).Values);
    }
    // #16: the rejection text names the header only.
    [Fact]
    public void RejectionText_NamesHeaderOnly()
    {
        var request = new HttpRequestMessage(HttpMethod.Get, "https://vendor.example/api");
        var ex = Assert.Throws<ArgumentException>(
            () => CredentialAttacher.Apply(request, CredentialLocation.Header, "date", "not-a-date"));
        Assert.Contains("date", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("not-a-date", ex.Message, StringComparison.Ordinal);
    }
    // #17: a non-JSON vendor body is never parsed.
    [Fact]
    public async Task VendorDetail_ParsedOnlyWhenJsonLike()
    {
        var feature = new ErrorNormalisationFeature(
            new CredProxErrorsOptions { Enabled = true, MaxNormalisedBodyBytes = 4096 },
            NullLogger<ErrorNormalisationFeature>.Instance);
        var content = new StringContent("""{"detail":"a\u0041b"}""");
        content.Headers.ContentType = MediaTypeHeaderValue.Parse("text/plain");
        var response = new HttpResponseMessage(HttpStatusCode.BadGateway) { Content = content };
        var context = M4Contexts.Create(out _, new() { [CredProxMetadata.Destination] = "acme" });
        context.Features.Get<CredProxRequestState>()!.ProxyResponse = response;
        await feature.ApplyAsync(context, default);
        // The feature rewrites the response in place; read the rewritten body back.
        var rewritten = await response.Content.ReadAsByteArrayAsync();
        using var document = JsonDocument.Parse(rewritten);
        var detail = document.RootElement.GetProperty("vendor_detail").GetString();
        Assert.Equal("""{"detail":"a\u0041b"}""", detail);
    }
    // Lead: a _method override is refused on a credentialed route, in every encoding
    // the upstream decodes, and never by accident on a name that merely starts with it.
    private static async Task ApplyHygiene(DefaultHttpContext context)
    {
        await new HeaderHygieneFeature(new CredProxCoreOptions(), new ConfigurationRoot([]))
            .ApplyAsync(context, default);
    }
    [Fact]
    public async Task MethodOverride_InQuery_IsRefused()
    {
        var context = M4Contexts.Create(out var request, new() { [CredProxMetadata.Credential] = "cred" });
        request.RequestUri = new Uri("https://vendor.example/api?_method=DELETE&x=1");
        await ApplyHygiene(context);
        Assert.Equal(403, context.Response.StatusCode);
    }
    [Fact]
    public async Task MethodOverride_EncodedNames_AreRefused()
    {
        foreach (var query in new[] { "%5Fmethod=DELETE", "_%6Dethod=DELETE" })
        {
            var context = M4Contexts.Create(out var request, new() { [CredProxMetadata.Credential] = "cred" });
            request.RequestUri = new Uri("https://vendor.example/api?" + query);
            await ApplyHygiene(context);
            Assert.Equal(403, context.Response.StatusCode);
        }
    }
    [Fact]
    public async Task MethodOverride_InFormBody_IsRefused()
    {
        var context = M4Contexts.Create(out var request, new() { [CredProxMetadata.Credential] = "cred" });
        request.Content = new StringContent("_method=DELETE&y=2", Encoding.UTF8, "application/x-www-form-urlencoded");
        await ApplyHygiene(context);
        Assert.Equal(403, context.Response.StatusCode);
    }
    [Fact]
    public async Task MethodOverride_ChunkedFormBody_IsRefused()
    {
        var context = M4Contexts.Create(out var request, new() { [CredProxMetadata.Credential] = "cred" });
        // No Content-Length: the body is inspected under the reservation anyway.
        var chunked = new StreamContent(new MemoryStream(Encoding.UTF8.GetBytes("_method=DELETE&y=2")));
        chunked.Headers.ContentType = MediaTypeHeaderValue.Parse("application/x-www-form-urlencoded");
        request.Content = chunked;
        await ApplyHygiene(context);
        Assert.Equal(403, context.Response.StatusCode);
    }
    [Fact]
    public async Task MethodOverride_UpperCaseMediaType_IsRefused()
    {
        var context = M4Contexts.Create(out var request, new() { [CredProxMetadata.Credential] = "cred" });
        var content = new StringContent("_method=DELETE", Encoding.UTF8);
        content.Headers.ContentType = MediaTypeHeaderValue.Parse("APPLICATION/X-WWW-FORM-URLENCODED");
        request.Content = content;
        await ApplyHygiene(context);
        Assert.Equal(403, context.Response.StatusCode);
    }
    [Fact]
    public async Task MethodOverride_SimilarName_IsNotRefused()
    {
        var context = M4Contexts.Create(out var request, new() { [CredProxMetadata.Credential] = "cred" });
        request.RequestUri = new Uri("https://vendor.example/api?_methodology=DELETE&x=1");
        request.Content = new StringContent("_methodology=DELETE", Encoding.UTF8, "application/x-www-form-urlencoded");
        await ApplyHygiene(context);
        Assert.NotEqual(403, context.Response.StatusCode);
        // The inspected body is replayed unchanged.
        Assert.Equal("_methodology=DELETE", await request.Content!.ReadAsStringAsync());
    }
    [Fact]
    public async Task MethodOverride_SemicolonSeparator_IsRefused()
    {
        var context = M4Contexts.Create(out var request, new() { [CredProxMetadata.Credential] = "cred" });
        request.RequestUri = new Uri("https://vendor.example/api?x=1;_method=DELETE");
        await ApplyHygiene(context);
        Assert.Equal(403, context.Response.StatusCode);
    }
    [Fact]
    public async Task MethodOverride_SemicolonWithoutOverride_IsNotRefused()
    {
        var context = M4Contexts.Create(out var request, new() { [CredProxMetadata.Credential] = "cred" });
        request.RequestUri = new Uri("https://vendor.example/api?x=1;a=b");
        request.Content = new StringContent("x=1;a=b", Encoding.UTF8, "application/x-www-form-urlencoded");
        await ApplyHygiene(context);
        Assert.NotEqual(403, context.Response.StatusCode);
        // The inspected body is replayed unchanged.
        Assert.Equal("x=1;a=b", await request.Content!.ReadAsStringAsync());
    }
    [Fact]
    public async Task MethodOverride_MultipartBody_IsNotParsed()
    {
        var context = M4Contexts.Create(out var request, new() { [CredProxMetadata.Credential] = "cred" });
        request.Content = new StringContent("--x\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\nDELETE\r\n--x--\r\n", Encoding.UTF8, "multipart/form-data");
        await ApplyHygiene(context);
        Assert.NotEqual(403, context.Response.StatusCode);
    }
}
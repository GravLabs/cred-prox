using System.Net;
using System.Text;
using CredProx;
using Microsoft.Extensions.Hosting;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// The committed wire attacks on the M69 slice B model allow-list and
/// claim check, written from the plan §3.8 and the rework brief: every refusal
/// and pass shape at the wire on a real host, the two forms, the fail-closed
/// set, and the casing bypass (under Refuse with no AddAi, a route carrying
/// "credprox.ai.models" must fail startup). Uncommitted until the verdict.
/// </summary>
public sealed class ModelAllowListWireAttackTests : IDisposable
{
    private readonly List<IHost> _hosts = [];

    public void Dispose()
    {
        foreach (var host in _hosts)
        {
            host.Dispose();
        }
    }

    private (HttpClient Client, AiProxyHost.Logs Logs) Host(
        IDictionary<string, string?> entries, bool reloadableSource = false, bool ai = true)
    {
        var (host, client, _, logs) = AiProxyHost.Start(entries, reloadableSource: reloadableSource, ai: ai);
        _hosts.Add(host);
        return (client, logs);
    }

    private static HttpRequestMessage Post(string path, string body, bool keyed = true, string contentType = "application/json")
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "http://proxy" + path)
        {
            Content = new StringContent(body, Encoding.UTF8, contentType),
        };
        if (keyed)
        {
            request.Headers.Add("X-CredProx-Key", "credprox-demo-key-alpha");
        }

        return request;
    }

    private static IDictionary<string, string?> Entries(string form, string callerList)
    {
        var entries = AiProxyHost.RouteEntries("chat-app");
        entries["ReverseProxy:Routes:acme:Metadata:CredProx.AI.Models"] = form;
        entries["CredProxAI:Models:Callers:chat-app:0"] = callerList;
        return entries;
    }

    // --- the opt-in is checked first ---

    [Fact]
    public async Task NoCallersHost_OptedInRoute_IsRefused403_WithNoCaller()
    {
        var entries = Entries("body", "gpt-4");
        foreach (var key in entries.Keys.Where(k => k.StartsWith("CredProx:Callers:", StringComparison.Ordinal)).ToList())
        {
            entries.Remove(key);
        }

        var (client, _) = Host(entries);
        var response = await client.SendAsync(Post("/acme/v1/chat/completions", """{"model":"gpt-4"}""", keyed: false));
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains("credprox.model_not_allowed", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task KeyedRequest_OnHostWithCallers_PassesWhenListed()
    {
        var (client, _) = Host(Entries("body", "gpt-4"));
        var response = await client.SendAsync(Post("/acme/v1/chat/completions", """{"model":"gpt-4"}"""));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    // --- the forms ---

    [Fact]
    public async Task AzureForm_ReadsTheOutboundPath_AndNeverTheBody()
    {
        var (client, _) = Host(Entries("azure-deployment", "dep-1"));
        var allowed = await client.SendAsync(
            Post("/acme/openai/deployments/dep-1/chat/completions", "not json at all"));
        Assert.Equal(HttpStatusCode.OK, allowed.StatusCode);
        var refused = await client.SendAsync(
            Post("/acme/openai/deployments/dep-2/chat/completions", """{"model":"dep-1"}"""));
        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
    }

    [Fact]
    public async Task AzureForm_WithoutADeploymentSegment_IsNoModel()
    {
        var (client, _) = Host(Entries("azure-deployment", "dep-1"));
        var response = await client.SendAsync(Post("/acme/chat/completions", """{"model":"dep-1"}"""));
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task BodyForm_IgnoresADeploymentSegmentInThePath()
    {
        var (client, _) = Host(Entries("body", "gpt-4"));
        var allowed = await client.SendAsync(
            Post("/acme/openai/deployments/dep-9/chat/completions", """{"model":"gpt-4"}"""));
        Assert.Equal(HttpStatusCode.OK, allowed.StatusCode);
        var refused = await client.SendAsync(
            Post("/acme/openai/deployments/gpt-4/chat/completions", """{"model":"gpt-3.5"}"""));
        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
    }

    [Fact]
    public async Task BodyForm_TopLevelArray_IsRefused()
    {
        var (client, _) = Host(Entries("body", "gpt-4"));
        var response = await client.SendAsync(Post("/acme/v1/chat/completions", """[{"model":"gpt-4"}]"""));
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task BodyForm_NestedModelKey_IsRefused()
    {
        var (client, _) = Host(Entries("body", "gpt-4"));
        var response = await client.SendAsync(Post("/acme/v1/chat/completions", """{"outer":{"model":"gpt-4"}}"""));
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task BodyForm_DuplicatedModelKey_IsRefused()
    {
        var (client, _) = Host(Entries("body", "gpt-4"));
        var response = await client.SendAsync(Post("/acme/v1/chat/completions", """{"model":"gpt-4","model":"gpt-4"}"""));
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task BodyForm_CompressedBody_IsRefused()
    {
        var (client, _) = Host(Entries("body", "gpt-4"));
        var response = await client.SendAsync(Post("/acme/v1/chat/completions", """{"model":"gpt-4"}""", contentType: "application/gzip"));
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task BodyForm_IdentityEncoding_Passes()
    {
        var (client, _) = Host(Entries("body", "gpt-4"));
        var content = new StringContent("""{"model":"gpt-4"}""", Encoding.UTF8, "application/json");
        content.Headers.Add("Content-Encoding", "identity");
        var request = new HttpRequestMessage(HttpMethod.Post, "http://proxy/acme/v1/chat/completions") { Content = content };
        request.Headers.Add("X-CredProx-Key", "credprox-demo-key-alpha");
        var response = await client.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task AzureForm_PathStartingAtTheDeploymentsSegment_Passes()
    {
        var (client, _) = Host(Entries("azure-deployment", "dep-1"));
        var response = await client.SendAsync(
            Post("/acme/deployments/dep-1/chat/completions", """{"model":"other"}"""));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task BodyForm_NonJsonBody_IsRefused()
    {
        var (client, _) = Host(Entries("body", "gpt-4"));
        var response = await client.SendAsync(Post("/acme/v1/chat/completions", "model=gpt-4", contentType: "application/x-www-form-urlencoded"));
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    // --- the caller lists ---

    [Fact]
    public async Task ExactEntry_IsCaseSensitive()
    {
        var (client, _) = Host(Entries("body", "gpt-4"));
        var response = await client.SendAsync(Post("/acme/v1/chat/completions", """{"model":"GPT-4"}"""));
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task TrailingStar_AllowsThePrefix()
    {
        var (client, _) = Host(Entries("body", "gpt-*"));
        var response = await client.SendAsync(Post("/acme/v1/chat/completions", """{"model":"gpt-4o"}"""));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task UnlistedCaller_RefusesByDefault_AndPassesUnderAllow()
    {
        var refuse = Entries("body", "gpt-4");
        refuse.Remove("CredProxAI:Models:Callers:chat-app:0");
        var (client, _) = Host(refuse);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(Post("/acme/v1/chat/completions", """{"model":"gpt-4"}"""))).StatusCode);

        var allow = Entries("body", "gpt-4");
        allow.Remove("CredProxAI:Models:Callers:chat-app:0");
        allow["CredProxAI:Models:UnlistedCallers"] = "Allow";
        var (client2, _) = Host(allow);
        Assert.Equal(HttpStatusCode.OK, (await client2.SendAsync(Post("/acme/v1/chat/completions", """{"model":"gpt-9"}"""))).StatusCode);
    }

    // --- the form value and the claim check ---

    [Fact]
    public void BadForm_RefusesStartup()
    {
        var entries = Entries("nope", "gpt-4");
        Assert.ThrowsAny<Exception>(() => AiProxyHost.Start(entries));
    }

    [Fact]
    public async Task BadFormOnReload_IsRefused_AndTheOldConfigKeepsServing()
    {
        var (host, client, reloadable, _) = AiProxyHost.Start(Entries("body", "gpt-4"), reloadableSource: true);
        _hosts.Add(host);
        reloadable!.Set("ReverseProxy:Routes:acme:Metadata:CredProx.AI.Models", "nope");
        reloadable.Reload();
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(Post("/acme/v1/chat/completions", """{"model":"gpt-4"}"""))).StatusCode);
    }

    [Fact]
    public void CasingBypass_UnderRefuseWithNoAddAi_LowerCaseKeyMustFailStartup()
    {
        // The claim check matches the prefix ordinally, so a route carrying the
        // lower-cased "credprox.ai.models" slips past it: under Refuse with no
        // AddAi the key sits inert instead of failing the load. The design says a
        // route that opts into a leg the host never turned on must not forward
        // unchecked, so this must fail startup.
        var entries = AiProxyHost.RouteEntries("chat-app");
        entries["ReverseProxy:Routes:acme:Metadata:credprox.ai.models"] = "body";
        entries["CredProx:RouteMetadata:UnknownKeys"] = "Refuse";
        Assert.ThrowsAny<Exception>(() => AiProxyHost.Start(entries, ai: false));
    }

    [Fact]
    public async Task MixedCaseOptInKey_WithAddAi_EnforcesExactlyLikeTheCanonicalSpelling()
    {
        var entries = Entries("body", "gpt-4");
        entries.Remove("ReverseProxy:Routes:acme:Metadata:CredProx.AI.Models");
        entries["ReverseProxy:Routes:acme:Metadata:credprox.AI.MODELS"] = "body";
        var (client, _) = Host(entries);
        Assert.Equal(
            HttpStatusCode.Forbidden,
            (await client.SendAsync(Post("/acme/v1/chat/completions", """{"model":"gpt-3.5"}"""))).StatusCode);
        Assert.Equal(
            HttpStatusCode.OK,
            (await client.SendAsync(Post("/acme/v1/chat/completions", """{"model":"gpt-4"}"""))).StatusCode);
    }

    [Fact]
    public async Task MixedCaseOptInKey_AppliedOnReload_Enforces()
    {
        var entries = Entries("body", "gpt-4");
        entries.Remove("ReverseProxy:Routes:acme:Metadata:CredProx.AI.Models");
        var (host, client, reloadable, _) = AiProxyHost.Start(entries, reloadableSource: true);
        _hosts.Add(host);
        reloadable!.Set("ReverseProxy:Routes:acme:Metadata:credprox.ai.models", "body");
        reloadable.Reload();
        Assert.Equal(
            HttpStatusCode.Forbidden,
            (await client.SendAsync(Post("/acme/v1/chat/completions", """{"model":"gpt-3.5"}"""))).StatusCode);
    }

    [Fact]
    public async Task CoreKeyInDifferentCase_BehavesLikeTheCanonicalSpelling()
    {
        var entries = AiProxyHost.RouteEntries("chat-app");
        entries.Remove("ReverseProxy:Routes:acme:Metadata:CredProx.Credential");
        entries.Remove("ReverseProxy:Routes:acme:Metadata:CredProx.Destination");
        entries["ReverseProxy:Routes:acme:Metadata:credprox.CREDENTIAL"] = "acme-key";
        entries["ReverseProxy:Routes:acme:Metadata:credprox.DESTINATION"] = "acme";
        var (client, _) = Host(entries);
        var response = await client.SendAsync(Post("/acme/v1/chat/completions", """{"model":"gpt-4"}"""));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task UnclaimedKey_WarnsNamingIt_AndTheAiSuggestionFollowsTheAiPrefix()
    {
        var entries = AiProxyHost.RouteEntries("chat-app");
        entries["ReverseProxy:Routes:acme:Metadata:CredProx.AI.Typo"] = "x";
        entries["ReverseProxy:Routes:acme:Metadata:CredProx.Typo"] = "x";
        var (_, logs) = Host(entries);
        var messages = logs.Messages.ToList();
        Assert.Contains(messages, m => m.Contains("CredProx.AI.Typo") && m.Contains("CredProx.AI package"));
        Assert.Contains(messages, m => m.Contains("CredProx.Typo") && !m.Contains("CredProx.AI package"));
    }
}

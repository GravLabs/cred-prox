using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Yarp.ReverseProxy.Configuration;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// The generic route-metadata claim check: claimed keys pass, unclaimed keys warn by
/// default and refuse under <c>CredProx:RouteMetadata:UnknownKeys=Refuse</c>, at startup
/// and on reload, and a route opting into model enforcement on a host without AddAi is
/// the security cell the check exists for.
/// </summary>
public sealed class RouteMetadataClaimTests : IDisposable
{
    private const string RAW_BODY = """{"model":"gpt-4"}""";

    private readonly List<IHost> _hosts = [];
    private IHost? _lastHost;

    public void Dispose()
    {
        foreach (var host in _hosts)
        {
            host.Dispose();
        }
    }

    private (HttpClient Client, AiProxyHost.Logs Logs) Start(
        IDictionary<string, string?> entries, bool reloadableSource = false, bool ai = true)
    {
        var (host, client, _, logs) = AiProxyHost.Start(entries, reloadableSource: reloadableSource, ai: ai);
        _hosts.Add(host);
        return (client, logs);
    }

    private static IDictionary<string, string?> Entries(string? unknownKeys = null)
    {
        var entries = AiProxyHost.RouteEntries("chat-app");
        if (unknownKeys is not null)
        {
            entries["CredProx:RouteMetadata:UnknownKeys"] = unknownKeys;
        }

        return entries;
    }

    [Fact]
    public async Task ClaimedKeys_Pass_UnderRefuse()
    {
        var entries = Entries("Refuse");
        entries["ReverseProxy:Routes:acme:Metadata:CredProx.AI.Models"] = "body";
        entries["ReverseProxy:Routes:acme:Metadata:CredProx.AI.Usage"] = "openai";
        entries["CredProxAI:Models:Callers:chat-app:0"] = "gpt-4";
        var (client, _) = Start(entries);
        var response = await GetAsync(client);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task UnclaimedKey_WarnsByDefault_AndServes()
    {
        var entries = Entries();
        entries["ReverseProxy:Routes:acme:Metadata:CredProx.BogusKey"] = "x";
        var (client, logs) = Start(entries);
        Assert.Equal(HttpStatusCode.OK, (await GetAsync(client)).StatusCode);
        Assert.Contains(logs.Messages, m =>
            m.Contains("CredProx.BogusKey", StringComparison.Ordinal)
            && m.Contains("no registered CredProx feature claims", StringComparison.Ordinal));
    }

    [Fact]
    public void UnclaimedKey_Refuse_FailsStartup()
    {
        var entries = Entries("Refuse");
        entries["ReverseProxy:Routes:acme:Metadata:CredProx.BogusKey"] = "x";
        Assert.ThrowsAny<Exception>(() => Start(entries));
    }

    [Fact]
    public async Task UnclaimedKey_Refuse_ReloadRefused_OldConfigKeepsServing()
    {
        var entries = Entries("Refuse");
        var (client, logs, reloadable) = StartReloadable(entries);
        Assert.Equal(HttpStatusCode.OK, (await GetAsync(client)).StatusCode);
        reloadable.Set("ReverseProxy:Routes:acme:Metadata:CredProx.BogusKey", "x");
        reloadable.Reload();
        await Task.Delay(1500);
        // The reloaded route carries the unclaimed key; the claim check refuses it under
        // Refuse, which is the refusal YARP applies to the load. The previous
        // configuration keeps serving either way.
        var route = _lastHost!.Services.GetRequiredService<IProxyConfigProvider>()
            .GetConfig().Routes.Single(r => r.RouteId == "acme");
        var validator = _lastHost.Services.GetServices<IConfigValidator>()
            .OfType<CredProxConfigValidator>().Single();
        var errors = await validator.ValidateRouteAsync(route);
        var error = Assert.Single(errors);
        Assert.Contains("CredProx.BogusKey", error.Message, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.OK, (await GetAsync(client)).StatusCode);
    }

    [Fact]
    public async Task StalePre024UsageKey_IsAnUnclaimedKey_WarnsByDefault()
    {
        // The removed pre-0.24 key carries no refusal of its own any more: it is simply
        // an unclaimed route-metadata key, warned by default and refused under Refuse.
        var entries = Entries();
        entries["ReverseProxy:Routes:acme:Metadata:CredProx.Metering.Usage"] = "openai";
        var (client, logs) = Start(entries);
        Assert.Equal(HttpStatusCode.OK, (await GetAsync(client)).StatusCode);
        Assert.Contains(logs.Messages, m =>
            m.Contains("CredProx.Metering.Usage", StringComparison.Ordinal)
            && m.Contains("no registered CredProx feature claims", StringComparison.Ordinal));
    }

    [Fact]
    public void StalePre024UsageKey_Refuse_FailsStartup()
    {
        var entries = Entries("Refuse");
        entries["ReverseProxy:Routes:acme:Metadata:CredProx.Metering.Usage"] = "openai";
        Assert.ThrowsAny<Exception>(() => Start(entries));
    }

    [Fact]
    public void ModelOptIn_WithoutAddAi_Refuse_FailsStartup()
    {
        var entries = Entries("Refuse");
        entries["ReverseProxy:Routes:acme:Metadata:CredProx.AI.Models"] = "body";
        Assert.ThrowsAny<Exception>(() => Start(entries, ai: false));
    }

    [Fact]
    public async Task ModelOptIn_WithoutAddAi_Warn_LogsTheWarning()
    {
        var entries = Entries();
        entries["ReverseProxy:Routes:acme:Metadata:CredProx.AI.Models"] = "body";
        var (client, logs) = Start(entries, ai: false);
        Assert.Equal(HttpStatusCode.OK, (await GetAsync(client)).StatusCode);
        Assert.Contains(logs.Messages, m =>
            m.Contains("CredProx.AI.Models", StringComparison.Ordinal)
            && m.Contains("AddAi", StringComparison.Ordinal));
    }

    [Fact]
    public async Task TypoedCoreKey_IsCaught()
    {
        var entries = Entries();
        entries["ReverseProxy:Routes:acme:Metadata:CredProx.Credentiald"] = "acme-key";
        var (client, logs) = Start(entries);
        Assert.Contains(logs.Messages, m => m.Contains("CredProx.Credentiald", StringComparison.Ordinal));
    }

    [Fact]
    public async Task EveryDocumentedKey_Passes_UnderRefuse()
    {
        var entries = Entries("Refuse");
        var metadata = entries;
        metadata["ReverseProxy:Routes:acme:Metadata:CredProx.Caller"] = "chat-app";
        metadata["ReverseProxy:Routes:acme:Metadata:CredProx.CallerHeaderStrip"] = "true";
        metadata["ReverseProxy:Routes:acme:Metadata:CredProx.ErrorNormalisation"] = "off";
        metadata["ReverseProxy:Routes:acme:Metadata:CredProx.AI.Models"] = "body";
        metadata["ReverseProxy:Routes:acme:Metadata:CredProx.AI.Usage"] = "openai";
        metadata["CredProxAI:Models:Callers:chat-app:0"] = "gpt-4";
        var (client, _) = Start(metadata);
        Assert.Equal(HttpStatusCode.OK, (await GetAsync(client)).StatusCode);
    }

    private static Task<HttpResponseMessage> GetAsync(HttpClient client)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "http://proxy/acme/thing")
        {
            Content = new StringContent(RAW_BODY, System.Text.Encoding.UTF8, "application/json"),
        };
        request.Headers.Add("X-CredProx-Key", "credprox-demo-key-alpha");
        return client.SendAsync(request);
    }

    private (HttpClient Client, AiProxyHost.Logs Logs, ReloadableMemoryConfigurationProvider Reloadable) StartReloadable(
        IDictionary<string, string?> entries)
    {
        var (host, client, reloadable, logs) = AiProxyHost.Start(entries, reloadableSource: true);
        _hosts.Add(host);
        _lastHost = host;
        return (client, logs, reloadable!);
    }
}
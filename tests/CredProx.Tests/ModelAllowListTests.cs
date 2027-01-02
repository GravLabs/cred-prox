using System.Net;
using System.Text;
using Microsoft.Extensions.Hosting;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// The per-caller model allow-list, driven through a real host: every refusal cell fails
/// first against the unguarded shape, and the replay cell pins that the measured body and
/// its content headers flow upstream unchanged.
/// </summary>
public sealed class ModelAllowListTests : IDisposable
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
        IDictionary<string, string?> entries,
        Func<HttpRequestMessage, int, HttpResponseMessage>? responder = null,
        bool ai = true)
    {
        var (host, client, _, logs) = AiProxyHost.Start(entries, ai: ai, responder: responder);
        _hosts.Add(host);
        return (client, logs);
    }

    private static IDictionary<string, string?> Entries(
        string modelsSection = "", string modelsMetadata = "body", string body = """{"model":"gpt-4"}""")
    {
        var entries = AiProxyHost.RouteEntries("chat-app");
        entries["ReverseProxy:Routes:acme:Metadata:CredProx.AI.Models"] = modelsMetadata;
        if (modelsSection.Length > 0)
        {
            entries["CredProxAI:Models:Callers:chat-app:0"] = modelsSection;
        }

        return entries;
    }

    private static HttpRequestMessage Post(string body, string contentType = "application/json")
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "http://proxy/acme/v1/chat/completions")
        {
            Content = new StringContent(body, Encoding.UTF8, contentType),
        };
        request.Headers.Add("X-CredProx-Key", "credprox-demo-key-alpha");
        return request;
    }

    [Fact]
    public async Task ListedModel_Passes()
    {
        var (client, _) = Host(Entries("gpt-4"));
        var response = await client.SendAsync(Post("""{"model":"gpt-4"}"""));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task UnlistedModel_Refused403_NamingTheCode()
    {
        var (client, _) = Host(Entries("gpt-4"));
        var response = await client.SendAsync(Post("""{"model":"gpt-3.5"}"""));
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains("credprox.model_not_allowed", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task TrailingStar_AllowsThePrefix_CaseSensitively()
    {
        var (client, _) = Host(Entries("gpt-*"));
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(Post("""{"model":"gpt-4"}"""))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(Post("""{"model":"GPT-4"}"""))).StatusCode);
    }

    [Fact]
    public async Task UnlistedCaller_RefusesByDefault_AndAllowsWhenSaid()
    {
        var (refusing, _) = Host(Entries(""));
        Assert.Equal(HttpStatusCode.Forbidden, (await refusing.SendAsync(Post("""{"model":"gpt-4"}"""))).StatusCode);

        var entries = Entries("");
        entries["CredProxAI:Models:UnlistedCallers"] = "Allow";
        var (allowing, _) = Host(entries);
        Assert.Equal(HttpStatusCode.OK, (await allowing.SendAsync(Post("""{"model":"anything"}"""))).StatusCode);
    }

    [Fact]
    public async Task OversizedBody_Refused()
    {
        var entries = Entries("gpt-4");
        entries["CredProxAI:Models:MaxInspectionBytes"] = "8";
        var (client, _) = Host(entries);
        var response = await client.SendAsync(Post("""{"model":"gpt-4-long-name"}"""));
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task UnparseableBody_Refused()
    {
        var (client, _) = Host(Entries("gpt-4"));
        var response = await client.SendAsync(Post("""{"model": """));
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task NonJsonBody_Refused()
    {
        var (client, _) = Host(Entries("gpt-4"));
        var response = await client.SendAsync(Post("model=gpt-4", "application/x-www-form-urlencoded"));
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task CompressedBody_Refused()
    {
        var (client, _) = Host(Entries("gpt-4"));
        var request = Post("""{"model":"gpt-4"}""");
        request.Content!.Headers.Add("Content-Encoding", "gzip");
        var response = await client.SendAsync(request);
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task DuplicatedModelKey_Refused()
    {
        var (client, _) = Host(Entries("gpt-4"));
        var response = await client.SendAsync(Post("""{"model":"gpt-4","model":"gpt-4"}"""));
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task EscapedModelName_CountsAsTheSameKey()
    {
        var (client, _) = Host(Entries("gpt-4"));
        var response = await client.SendAsync(Post("""{"\u006Dodel":"gpt-4"}"""));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task AzureDeploymentPath_ModelComesFromThePath()
    {
        var entries = Entries("deployment-a", modelsMetadata: "azure-deployment");
        entries["ReverseProxy:Routes:acme:Match:Path"] = "/openai/deployments/{**catch-all}";
        var (client, _) = Host(entries);
        var request = new HttpRequestMessage(HttpMethod.Post, "http://proxy/openai/deployments/deployment-a/chat/completions")
        {
            Content = new StringContent("{}", Encoding.UTF8, "application/json"),
        };
        request.Headers.Add("X-CredProx-Key", "credprox-demo-key-alpha");
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(request)).StatusCode);

        var wrong = new HttpRequestMessage(HttpMethod.Post, "http://proxy/openai/deployments/deployment-b/chat/completions")
        {
            Content = new StringContent("{}", Encoding.UTF8, "application/json"),
        };
        wrong.Headers.Add("X-CredProx-Key", "credprox-demo-key-alpha");
        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(wrong)).StatusCode);
    }

    [Fact]
    public async Task MeasuredBodyAndHeaders_ReplayUnchanged()
    {
        var (client, _) = Host(
            Entries("gpt-4"),
            responder: (request, _) =>
            {
                var echoed = request.Content is null
                    ? string.Empty
                    : request.Content.ReadAsStringAsync().GetAwaiter().GetResult();
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(echoed, Encoding.UTF8,
                        request.Content?.Headers.ContentType?.MediaType ?? "application/json"),
                };
            });
        var body = """{"model":"gpt-4","messages":[{"role":"user","content":"hi"}]}""";
        var response = await client.SendAsync(Post(body));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(body, await response.Content.ReadAsStringAsync());
        Assert.Equal("application/json", response.Content.Headers.ContentType?.MediaType);
    }

    [Fact]
    public async Task RouteWithoutTheOptIn_MetersNoModels()
    {
        var entries = Entries("gpt-4", modelsMetadata: "");
        var (client, _) = Host(entries);
        var response = await client.SendAsync(Post("""{"model":"anything-at-all"}"""));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task OptedInRoute_WithoutCallerIdentity_IsRefused()
    {
        // A route that opts out of caller authentication with CredProx.Caller=anonymous:
        // no caller identity, so no list can match. Refused, never forwarded unchecked.
        var entries = Entries("gpt-4");
        entries["ReverseProxy:Routes:acme:Metadata:CredProx.Caller"] = "anonymous";
        var (client, _) = Host(entries);
        var request = new HttpRequestMessage(HttpMethod.Post, "http://proxy/acme/v1/chat/completions")
        {
            Content = new StringContent("""{"model":"gpt-4"}""", Encoding.UTF8, "application/json"),
        };
        var response = await client.SendAsync(request);
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains("credprox.model_not_allowed", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task OptedInRoute_OnHostWithNoCallers_IsRefused()
    {
        // No callers configured at all: CallerIdentity never registers, the opt-in still
        // refuses.
        var entries = Entries("gpt-4");
        entries.Remove("CredProx:Callers:chat-app:Keys:0:KeyId");
        entries.Remove("CredProx:Callers:chat-app:Keys:0:KeyHash");
        var (client, _) = Host(entries);
        var response = await client.SendAsync(Post("""{"model":"gpt-4"}"""));
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task AzureForm_ReadsTheOutgoingPath_AfterTransforms()
    {
        // The route rewrites /acme/{**catch-all} to the Azure deployment shape, so the
        // vendor sees the deployment segment the incoming path never carried.
        var entries = Entries("deployment-a", modelsMetadata: "azure-deployment");
        entries["ReverseProxy:Routes:acme:Transforms:0:PathPattern"] =
            "/openai/deployments/deployment-a/{**catch-all}";
        var (client, _) = Host(entries);
        var request = new HttpRequestMessage(HttpMethod.Post, "http://proxy/acme/anything")
        {
            Content = new StringContent("{}", Encoding.UTF8, "application/json"),
        };
        request.Headers.Add("X-CredProx-Key", "credprox-demo-key-alpha");
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(request)).StatusCode);
    }

    [Fact]
    public async Task BodyForm_IgnoresADeploymentSegmentInThePath()
    {
        var (client, _) = Host(Entries("gpt-4"));
        var request = new HttpRequestMessage(HttpMethod.Post, "http://proxy/acme/deployments/deployment-x/chat")
        {
            Content = new StringContent("""{"model":"gpt-4"}""", Encoding.UTF8, "application/json"),
        };
        request.Headers.Add("X-CredProx-Key", "credprox-demo-key-alpha");
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(request)).StatusCode);
    }

    [Fact]
    public async Task TopLevelArrayBody_Refused()
    {
        var (client, _) = Host(Entries("gpt-4"));
        var response = await client.SendAsync(Post("""[{"model":"gpt-4"}]"""));
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public void UnknownFormValue_RefusedAtStartup()
    {
        var entries = Entries("gpt-4", modelsMetadata: "yes");
        Assert.ThrowsAny<Exception>(() => AiProxyHost.Start(entries));
    }

    [Fact]
    public async Task Refusals_EmitTheCounterByReason()
    {
        using var listener = new System.Diagnostics.Metrics.MeterListener();
        var rejections = new List<long>();
        listener.InstrumentPublished = (instrument, l) =>
        {
            if (instrument.Name == "credprox.ai.model_rejections")
            {
                l.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>((instrument, measurement, tags, state) => rejections.Add(measurement));
        listener.Start();

        var (client, _) = Host(Entries("gpt-4"));
        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(Post("""{"model":"gpt-3.5"}"""))).StatusCode);
        await Task.Delay(200);
        Assert.NotEmpty(rejections);
    }
}
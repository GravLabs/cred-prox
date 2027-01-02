using System.Net;
using System.Text;
using CredProx.Abstractions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// The committed attack tests for the public provider-refusal hook,
/// driven from a third-party-style provider with no internals access: every
/// attacker-chosen shape must fall back to the generic 502 or be sanitised, and
/// never reflect attacker-chosen bytes. Uncommitted until the verdict.
/// </summary>
public sealed class RefusalHookAttackTests : IDisposable
{
    private readonly List<IHost> _hosts = [];

    public void Dispose()
    {
        foreach (var host in _hosts)
        {
            host.Dispose();
        }
    }

    public sealed class AttackOptions
    {
        public int Status { get; set; } = 429;
        public string Code { get; set; } = "credprox.key_pool_cooled";
        public string Title { get; set; } = "cooled";
        public int RetryAfter { get; set; } = 7;
        public bool PartialWrite { get; set; }
    }

    public sealed class AttackProvider : ICredentialProvider<AttackOptions>
    {
        private readonly Microsoft.AspNetCore.Http.IHttpContextAccessor _accessor;

        public AttackProvider(Microsoft.AspNetCore.Http.IHttpContextAccessor accessor) => _accessor = accessor;

        public string Type => "Attack";

        public async ValueTask<string> GetCredentialAsync(
            AttackOptions options, ISecretAccessor secrets, CredentialRequestContext context, CancellationToken cancellationToken)
        {
            if (options.PartialWrite)
            {
                // A plugin that has already put bytes on the wire before refusing.
                var response = _accessor.HttpContext!.Response;
                response.StatusCode = (int)HttpStatusCode.OK;
                await response.WriteAsync("partial-bytes");
            }

            throw new CredentialRefusalException(
                options.Status, options.Code, options.Title, TimeSpan.FromSeconds(options.RetryAfter));
        }
    }

    private (HttpClient Client, int Calls) Host(IDictionary<string, string?> entries)
    {
        var calls = 0;
        var (host, client, _, _) = AiProxyHost.Start(
            entries,
            responder: (request, _) =>
            {
                calls++;
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("ok", Encoding.UTF8, "text/plain"),
                };
            },
            extraServices: services =>
            {
                services.AddHttpContextAccessor();
                services.AddCredProxCredentialType<AttackProvider, AttackOptions>("Attack");
            });
        _hosts.Add(host);
        return (client, calls);
    }

    private static IDictionary<string, string?> Entries(
        int status = 429, string code = "credprox.key_pool_cooled", string title = "cooled",
        int retryAfter = 7, bool partialWrite = false)
    {
        var entries = AiProxyHost.RouteEntries("chat-app");
        entries["CredProx:Credentials:pool:Type"] = "Attack";
        entries["CredProx:Credentials:pool:Status"] = status.ToString();
        entries["CredProx:Credentials:pool:Code"] = code;
        entries["CredProx:Credentials:pool:Title"] = title;
        entries["CredProx:Credentials:pool:RetryAfter"] = retryAfter.ToString();
        entries["CredProx:Credentials:pool:PartialWrite"] = partialWrite ? "true" : "false";
        entries["ReverseProxy:Routes:acme:Metadata:CredProx.Credential"] = "pool";
        return entries;
    }

    private static HttpRequestMessage Get()
    {
        var request = new HttpRequestMessage(HttpMethod.Get, "http://proxy/acme/v1/things");
        request.Headers.Add("X-CredProx-Key", "credprox-demo-key-alpha");
        return request;
    }

    [Theory]
    [InlineData(200)]
    [InlineData(302)]
    [InlineData(0)]
    [InlineData(999)]
    public async Task InvalidStatus_FallsBackTo502_NoVendorCall(int status)
    {
        var (client, calls) = Host(Entries(status: status));
        var response = await client.SendAsync(Get());
        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
        Assert.Contains("credprox.credential_unavailable", await response.Content.ReadAsStringAsync());
        Assert.Equal(0, calls);
    }

    [Theory]
    [InlineData("plugin.forge")]
    [InlineData("credprox")]
    [InlineData("credprox.UPPER")]
    [InlineData("credprox.bad code")]
    [InlineData("credprox.bad\r\nX-Injected: 1")]
    [InlineData("credprox.{x")]
    public async Task InvalidCode_FallsBackTo502_NoVendorCall(string code)
    {
        var (client, calls) = Host(Entries(code: code));
        var response = await client.SendAsync(Get());
        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains("credprox.credential_unavailable", body);
        Assert.DoesNotContain("\"" + code + "\"", body);
        Assert.Contains("The outbound credential could not be obtained.", body);
        Assert.Equal(0, calls);
    }

    [Theory]
    [InlineData(400)]
    [InlineData(599)]
    public async Task BoundaryStatus_PassesThroughWithThePluginCodeAndTitle(int status)
    {
        var (client, calls) = Host(Entries(status: status));
        var response = await client.SendAsync(Get());
        Assert.Equal((HttpStatusCode)status, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains("credprox.key_pool_cooled", body);
        Assert.Contains("cooled", body);
        Assert.Equal(0, calls);
    }

    [Fact]
    public async Task HugeTitle_IsCappedOrFallsBack_NeverReflectedWhole()
    {
        var title = new string('T', 4096);
        var (client, calls) = Host(Entries(title: title));
        var response = await client.SendAsync(Get());
        var body = await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain(title, body);
        Assert.True(body.Length < 1024, $"the response body reflects the huge title: {body.Length} bytes");
        Assert.Equal(0, calls);
    }

    [Theory]
    [InlineData("cooled\u0007x")]
    [InlineData("cooled\u009Fx")]
    [InlineData("cooled\u2028x")]
    [InlineData("cooled\u2029x")]
    [InlineData("")]
    public async Task TitleOutsideTheShape_FallsBackToTheGenericTitle(string title)
    {
        var (client, calls) = Host(Entries(title: title));
        var response = await client.SendAsync(Get());
        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains("The outbound credential could not be obtained.", body);
        Assert.DoesNotContain("\"title\":\"" + title + "\"", body);
        Assert.Equal(0, calls);
    }

    [Fact]
    public async Task TitleAtThe200Boundary_PassesThrough()
    {
        var title = new string('T', 200);
        var (client, calls) = Host(Entries(title: title));
        var response = await client.SendAsync(Get());
        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains(title, body);
        Assert.Equal(0, calls);
    }

    [Fact]
    public async Task TitleOfExactly200_IsAccepted()
    {
        var title = new string('T', 200);
        var (client, _) = Host(Entries(title: title));
        var response = await client.SendAsync(Get());
        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains(title, body);
    }

    [Fact]
    public async Task TitleOf201_FallsBackToGeneric()
    {
        var (client, _) = Host(Entries(title: new string('T', 201)));
        var response = await client.SendAsync(Get());
        var body = await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain(new string('T', 201), body);
        Assert.Contains("The outbound credential could not be obtained.", body);
    }

    [Fact]
    public async Task TitleWithCrLf_FallsBackToGeneric()
    {
        var (client, _) = Host(Entries(title: "line\r\nbreak"));
        var response = await client.SendAsync(Get());
        var body = await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain("line\r\nbreak", body);
        Assert.Contains("The outbound credential could not be obtained.", body);
    }

    [Fact]
    public async Task TitleWithLineSeparator_FallsBackToGeneric()
    {
        var (client, _) = Host(Entries(title: "sep\u2028line"));
        var response = await client.SendAsync(Get());
        var body = await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain("sep\u2028line", body);
        Assert.Contains("The outbound credential could not be obtained.", body);
    }

    [Fact]
    public async Task NegativeRetryAfter_ClampsToOne()
    {
        var (client, _) = Host(Entries(retryAfter: -5));
        var response = await client.SendAsync(Get());
        Assert.Equal(HttpStatusCode.TooManyRequests, response.StatusCode);
        var values = response.Headers.GetValues("Retry-After");
        Assert.Equal("1", string.Join(",", values));
    }

    [Fact]
    public async Task AbsurdRetryAfter_StaysANumericHeader()
    {
        var (client, _) = Host(Entries(retryAfter: 2_000_000_000));
        var response = await client.SendAsync(Get());
        Assert.Equal(HttpStatusCode.TooManyRequests, response.StatusCode);
        var value = string.Join(",", response.Headers.GetValues("Retry-After"));
        Assert.Matches("^[0-9]+$", value);
        Assert.Equal("2000000000", value);
    }

    [Fact]
    public async Task PartialWrite_KeepsThePartialBytes_AndAppendsNoProblemBody()
    {
        var (client, calls) = Host(Entries(partialWrite: true));
        var response = await client.SendAsync(Get());
        var body = await response.Content.ReadAsStringAsync();
        Assert.StartsWith("partial-bytes", body);
        Assert.DoesNotContain("credprox.", body);
        Assert.Equal(0, calls);
    }
}

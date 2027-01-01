using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using CredProx;
using CredProx.Abstractions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;
namespace CredProx.Tests;
/// <summary>
/// The 0.23.0 RC follow-ups on the _method inspection: a compressed urlencoded
/// body cannot be inspected by decoding raw bytes, so under an operation
/// allow-list it is refused and otherwise forwarded unread; and the replay of an
/// inspected body carries every content header except Content-Length, so a
/// labelled form body reaches the upstream with its labelling intact.
/// </summary>
public sealed class MethodOverrideInspectionTests
{
    private static byte[] Gzip(string text)
    {
        using var buffer = new MemoryStream();
        using (var gzip = new GZipStream(buffer, CompressionLevel.Optimal, true))
        {
            gzip.Write(Encoding.UTF8.GetBytes(text));
        }
        return buffer.ToArray();
    }

    private static CallerRegistryProvider RegistryWithOperations()
    {
        var entries = new Dictionary<string, string?>
        {
            ["CredProx:Callers:app-a:Keys:0:KeyId"] = "k1",
            ["CredProx:Callers:app-a:Keys:0:KeyHash"] =
                "sha256:" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes("unused"))).ToLowerInvariant(),
            ["CredProx:Callers:app-a:Operations:0:Route"] = "reports",
            ["CredProx:Callers:app-a:Operations:0:Methods:0"] = "POST",
            ["CredProx:Callers:app-a:Operations:0:Paths:0"] = "/reports/*",
        };
        var config = new ConfigurationBuilder().AddInMemoryCollection(entries).Build();
        return new CallerRegistryProvider(
            new CallerBinder(config, new SecretAccessorFactory(new ConfigurationSecretSource(config)), []),
            new ConfigurationSecretSource(config),
            NullLogger<CallerRegistryProvider>.Instance);
    }

    private static (DefaultHttpContext Context, HttpRequestMessage Request) Setup(
        bool allowList, byte[] body, string encoding)
    {
        var context = M4Contexts.Create(out var request, new() { [CredProxMetadata.Credential] = "cred" });
        if (allowList)
        {
            context.Features.Set(new CallerIdentity("app-a", "k1"));
            var services = new ServiceCollection();
            services.AddSingleton(RegistryWithOperations());
            context.RequestServices = services.BuildServiceProvider();
        }
        request.Method = HttpMethod.Post;
        var content = new ByteArrayContent(body);
        content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/x-www-form-urlencoded");
        if (encoding.Length > 0)
        {
            content.Headers.ContentEncoding.Add(encoding);
        }
        request.Content = content;
        return (context, request);
    }

    private static async Task ApplyAsync(DefaultHttpContext context) =>
        await new HeaderHygieneFeature(new CredProxCoreOptions(), new ConfigurationRoot([]))
            .ApplyAsync(context, default);

    [Fact]
    public async Task EncodedFormBody_CarryingMethodOverride_IsRefusedUnderTheAllowList()
    {
        var (context, _) = Setup(true, Gzip("_method=DELETE&y=2"), "gzip");
        await ApplyAsync(context);
        Assert.Equal(403, context.Response.StatusCode);
    }

    [Fact]
    public async Task EncodedFormBody_WithoutMethodOverride_ForwardedUnreadAndKeepsItsEncoding()
    {
        var original = Gzip("y=2");
        var (context, request) = Setup(false, original, "gzip");
        await ApplyAsync(context);
        Assert.NotEqual(403, context.Response.StatusCode);
        // Forwarded unread: the body arrives byte-identical with its encoding intact.
        Assert.Contains("gzip", request.Content!.Headers.ContentEncoding);
        await using var stream = await request.Content.ReadAsStreamAsync();
        using var drained = new MemoryStream();
        await stream.CopyToAsync(drained);
        Assert.Equal(original, drained.ToArray());
    }

    [Fact]
    public async Task EncodedFormBody_UnderTheAllowListWithoutOverride_IsRefused()
    {
        // Fail closed like the over-cap case: an allow-listed caller's compressed
        // body is refused unread rather than forwarded without inspection.
        var (context, _) = Setup(true, Gzip("y=2"), "gzip");
        await ApplyAsync(context);
        Assert.Equal(403, context.Response.StatusCode);
    }

    [Fact]
    public async Task InspectedFormBody_ReplayCarriesEveryContentHeaderExceptLength()
    {
        var (context, request) = Setup(false, Encoding.UTF8.GetBytes("y=2"), "");
        request.Content!.Headers.ContentEncoding.Add("identity");
        request.Content.Headers.TryAddWithoutValidation("Content-Language", "en");
        await ApplyAsync(context);
        Assert.NotEqual(403, context.Response.StatusCode);
        Assert.Equal("en", Assert.Single(request.Content!.Headers.GetValues("Content-Language")));
        Assert.Contains("identity", request.Content.Headers.ContentEncoding);
        Assert.Equal("application/x-www-form-urlencoded", request.Content.Headers.ContentType!.MediaType);
        await using var stream = await request.Content.ReadAsStreamAsync();
        using var drained = new MemoryStream();
        await stream.CopyToAsync(drained);
        Assert.Equal("y=2", Encoding.UTF8.GetString(drained.ToArray()));
    }
}
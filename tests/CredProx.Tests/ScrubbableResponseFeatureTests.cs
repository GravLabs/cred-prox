using CredProx;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// On a route that attaches a credential, with scrubbing on, the caller can ask only for a
/// response the scrubber reads whole: decodable codings, readable charsets, no ranges.
/// </summary>
public sealed class ScrubbableResponseFeatureTests
{
    private static readonly Dictionary<string, string> Credentialed = new() { [CredProxMetadata.Credential] = "vendor" };

    private static ScrubbableResponseFeature Feature(bool enabled = true) =>
        new(new CredProxScrubbingOptions { Enabled = enabled });

    private static async Task<HttpRequestMessage> ShapeAsync(
        Dictionary<string, string>? metadata, (string Name, string Value)[] headers, bool enabled = true)
    {
        var context = M4Contexts.Create(out var proxyRequest, metadata);
        foreach (var (name, value) in headers)
        {
            proxyRequest.Headers.TryAddWithoutValidation(name, value);
        }

        await Feature(enabled).ApplyAsync(context, default);
        return proxyRequest;
    }

    private static string? Header(HttpRequestMessage request, string name) =>
        request.Headers.NonValidated.TryGetValues(name, out var values) ? string.Join(", ", values) : null;

    [Theory]
    [InlineData("zstd", "identity")]
    [InlineData("*", "identity")]
    [InlineData("zstd, gzip;q=0.8, br", "gzip;q=0.8, br")]
    [InlineData("gzip, deflate, br, zstd, *;q=0.1", "gzip, deflate, br")]
    [InlineData("compress, identity;q=0.5", "identity;q=0.5")]
    public async Task AcceptEncoding_NarrowedToDecodableCodings(string sent, string forwarded)
    {
        var request = await ShapeAsync(Credentialed, [("Accept-Encoding", sent)]);

        Assert.Equal(forwarded, Header(request, "Accept-Encoding"));
    }

    [Fact]
    public async Task AcceptEncoding_AlreadyDecodable_LeftAsSent()
    {
        var request = await ShapeAsync(Credentialed, [("Accept-Encoding", "gzip;q=1.0, br")]);

        Assert.Equal("gzip;q=1.0, br", Header(request, "Accept-Encoding"));
    }

    [Theory]
    [InlineData("utf-16", "utf-8")]
    [InlineData("utf-16, iso-8859-1;q=0.5, *", "iso-8859-1;q=0.5")]
    [InlineData("UTF-8", "UTF-8")]
    public async Task AcceptCharset_NarrowedToReadableCharsets(string sent, string forwarded)
    {
        var request = await ShapeAsync(Credentialed, [("Accept-Charset", sent)]);

        Assert.Equal(forwarded, Header(request, "Accept-Charset"));
    }

    [Fact]
    public async Task RangeAndIfRange_Removed_OtherHeadersKept()
    {
        var request = await ShapeAsync(
            Credentialed,
            [("Range", "bytes=10-20"), ("If-Range", "\"etag\""), ("Accept", "application/octet-stream")]);

        Assert.Null(Header(request, "Range"));
        Assert.Null(Header(request, "If-Range"));
        Assert.Equal("application/octet-stream", Header(request, "Accept"));
    }

    [Fact]
    public async Task AbsentHeaders_StayAbsent()
    {
        var request = await ShapeAsync(Credentialed, []);

        Assert.Null(Header(request, "Accept-Encoding"));
        Assert.Null(Header(request, "Accept-Charset"));
    }

    [Fact]
    public async Task RouteWithoutCredential_Untouched()
    {
        var request = await ShapeAsync(null, [("Accept-Encoding", "zstd"), ("Range", "bytes=0-1")]);

        Assert.Equal("zstd", Header(request, "Accept-Encoding"));
        Assert.Equal("bytes=0-1", Header(request, "Range"));
    }

    [Fact]
    public async Task ScrubbingOff_Untouched()
    {
        var request = await ShapeAsync(Credentialed, [("Accept-Encoding", "zstd"), ("Range", "bytes=0-1")], enabled: false);

        Assert.Equal("zstd", Header(request, "Accept-Encoding"));
        Assert.Equal("bytes=0-1", Header(request, "Range"));
    }

    [Fact]
    public void AddCredProx_RunsTheFeatureBeforeCredentialAttach()
    {
        var services = new ServiceCollection();
        services.AddCredProx(new ConfigurationBuilder().Build());
        services.AddReverseProxy().AddCredProx();

        using var provider = services.BuildServiceProvider();
        var features = provider.GetRequiredService<CredProxPipeline>().RequestFeatures.ToList();

        var shaping = features.FindIndex(feature => feature is ScrubbableResponseFeature);
        Assert.True(shaping >= 0);
        Assert.True(shaping < features.FindIndex(feature => feature is CredentialAttachFeature));
    }
}

using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using CredProx;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// Credential-endpoint responses (token, login, exchange, discovery, key sets) are read
/// through a 64 KiB bound: a larger body, declared or streamed, is refused rather than
/// buffered whole, both at the provider call site and on the credential clients.
/// </summary>
public sealed class CredentialResponseSizeTests
{
    private const string Subject = "The token endpoint for credential 'test'";
    private const int Cap = CredentialEndpoint.MaxResponseBytes;

    [Fact]
    public async Task SendAsync_DeclaredLengthOverTheCap_IsRefused()
    {
        var client = ClientReturning(() => new ByteArrayContent(new byte[Cap + 1]));

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            CredentialEndpoint.SendAsync(client, Get(), Subject, CancellationToken.None));

        Assert.Equal($"{Subject} answered with a body over {Cap} bytes; CredProx refuses it.", ex.Message);
    }

    [Fact]
    public async Task SendAsync_StreamedBodyOverTheCap_IsRefusedWithoutReadingItAll()
    {
        var source = new CountingStream(new byte[Cap * 16]);
        var client = ClientReturning(() => new StreamContent(new ForwardOnlyStream(source)));

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            CredentialEndpoint.SendAsync(client, Get(), Subject, CancellationToken.None));

        Assert.True(source.BytesRead <= Cap + 8192, $"read {source.BytesRead} bytes");
    }

    [Fact]
    public async Task SendAsync_BodyAtTheCap_IsReturnedWithItsContentHeaders()
    {
        var client = ClientReturning(() =>
        {
            var content = new StreamContent(new ForwardOnlyStream(new MemoryStream(new byte[Cap])));
            content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            return content;
        });

        using var response = await CredentialEndpoint.SendAsync(client, Get(), Subject, CancellationToken.None);

        Assert.Equal(Cap, (await response.Content.ReadAsByteArrayAsync()).Length);
        Assert.Equal("application/json", response.Content.Headers.ContentType!.MediaType);
    }

    [Fact]
    public async Task CredentialClientHandler_StreamedBodyOverTheCap_IsRefused()
    {
        var inner = new StubHttpHandler((_, _) => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StreamContent(new ForwardOnlyStream(new MemoryStream(new byte[Cap + 1]))),
        });
        using var invoker = new HttpMessageInvoker(new CredentialResponseSizeHandler { InnerHandler = inner });

        await Assert.ThrowsAsync<InvalidOperationException>(() => invoker.SendAsync(Get(), CancellationToken.None));
    }

    [Fact]
    public async Task CredentialClientHandler_SmallBody_PassesThrough()
    {
        var inner = new StubHttpHandler(HttpStatusCode.OK, """{"keys":[]}""");
        using var invoker = new HttpMessageInvoker(new CredentialResponseSizeHandler { InnerHandler = inner });

        using var response = await invoker.SendAsync(Get(), CancellationToken.None);

        Assert.Equal("""{"keys":[]}""", await response.Content.ReadAsStringAsync());
    }

    private static HttpRequestMessage Get() => new(HttpMethod.Get, "https://idp.example/token");

    private static HttpClient ClientReturning(Func<HttpContent> content) =>
        new(new StubHttpHandler((_, _) => new HttpResponseMessage(HttpStatusCode.OK) { Content = content() }));

    // Counts what was read, and keeps the count readable after the content disposes it.
    private sealed class CountingStream(byte[] data) : MemoryStream(data)
    {
        public long BytesRead { get; private set; }

        public override int Read(byte[] buffer, int offset, int count)
        {
            var read = base.Read(buffer, offset, count);
            BytesRead += read;
            return read;
        }
    }
}

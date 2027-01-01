using System.Net.WebSockets;
using Xunit;
namespace CredProx.SampleSmokes;
// Offline cells for the WebSocketEcho sample: the upgrade request carries the
// credential and the frames flow both ways; with scrubbing on the proxy refuses
// the upgrade instead of silently leaving the frames unredacted.
[Collection("WebSocketEcho")]
public class WebSocketEchoSmokeTests(WebSocketEchoFixture fixture)
{
    [Fact]
    [Trait("Sample", "WebSocketEcho")]
    public async Task Upgrade_CarriesTheCredential_AndEchoesFrames()
    {
        var host = fixture.StartHost(scrubbing: false);
        await fixture.WaitForPortAsync(WebSocketEchoFixture.HostUrl);
        using var socket = new ClientWebSocket();
        await socket.ConnectAsync(new Uri(WebSocketEchoFixture.HostUrl.Replace("http://", "ws://") + "/ws"), CancellationToken.None);
        var send = new byte[] { (byte)'h', (byte)'i' };
        await socket.SendAsync(send, WebSocketMessageType.Text, true, CancellationToken.None);
        var buffer = new byte[1024];
        var received = await socket.ReceiveAsync(buffer, CancellationToken.None);
        Assert.Equal(WebSocketMessageType.Text, received.MessageType);
        Assert.Equal("hi", System.Text.Encoding.UTF8.GetString(buffer, 0, received.Count));
        Assert.Equal("Bearer " + WebSocketEchoFixture.DemoKey, await fixture.StubAuthAsync());
        Assert.False(host.HasExited);
    }

    [Fact]
    [Trait("Sample", "WebSocketEcho")]
    public async Task ScrubbingOn_RefusesTheUpgradeWithAProblem()
    {
        var host = fixture.StartHost(scrubbing: true);
        await fixture.WaitForPortAsync(WebSocketEchoFixture.ScrubbingHostUrl);
        using var client = new HttpClient { BaseAddress = new Uri(WebSocketEchoFixture.ScrubbingHostUrl) };
        using var request = new HttpRequestMessage(HttpMethod.Get, "/ws");
        request.Headers.Add("Connection", "Upgrade");
        request.Headers.Add("Upgrade", "websocket");
        request.Headers.Add("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==");
        request.Headers.Add("Sec-WebSocket-Version", "13");
        using var response = await client.SendAsync(request);
        Assert.Equal(System.Net.HttpStatusCode.Forbidden, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains("credprox.upgrade_refused", body, StringComparison.Ordinal);
    }
}
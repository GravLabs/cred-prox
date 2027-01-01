using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Xunit;
namespace CredProx.Tests;
/// <summary>
/// The upgrade recognition the scrubbing refusal rests on: the framework's own
/// signals for every upgrade shape, the headers as belt-and-braces, and a plain
/// GET that must never be caught.
/// </summary>
public sealed class UpgradeRequestsTests
{
    [Fact]
    public void Http11Upgrade_IsDetected()
    {
        var context = new DefaultHttpContext();
        context.Request.Method = HttpMethods.Get;
        context.Features.Set<IHttpUpgradeFeature>(new FakeUpgradeFeature(true));
        Assert.True(UpgradeRequests.IsUpgradeRequest(context));
    }

    [Theory]
    [InlineData("keep-alive, Upgrade")]
    [InlineData("Upgrade")]
    [InlineData("upgrade")]
    [InlineData("keep-alive,upgrade")]
    [InlineData("KEEP-ALIVE, UPGRADE")]
    public void ConnectionHeaderVariants_AreDetected(string connection)
    {
        var context = new DefaultHttpContext();
        context.Request.Method = HttpMethods.Get;
        context.Request.Headers.Connection = connection;
        Assert.True(UpgradeRequests.IsUpgradeRequest(context));
    }

    [Fact]
    public void SecWebSocketKey_IsDetected()
    {
        var context = new DefaultHttpContext();
        context.Request.Method = HttpMethods.Get;
        context.Request.Headers["Sec-WebSocket-Key"] = "dGhlIHNhbXBsZSBub25jZQ==";
        Assert.True(UpgradeRequests.IsUpgradeRequest(context));
    }

    [Fact]
    public void ExtendedConnect_IsDetectedThroughTheFeature()
    {
        var context = new DefaultHttpContext();
        // The method alone is not the signal here: the feature says extended
        // connect, and that is what HTTP/2 and HTTP/3 carry.
        context.Request.Method = HttpMethods.Get;
        context.Features.Set<IHttpExtendedConnectFeature>(new FakeExtendedConnectFeature());
        Assert.True(UpgradeRequests.IsUpgradeRequest(context));
    }

    [Fact]
    public void PlainConnect_IsDetected()
    {
        var context = new DefaultHttpContext();
        context.Request.Method = HttpMethods.Connect;
        Assert.True(UpgradeRequests.IsUpgradeRequest(context));
    }

    [Fact]
    public void NormalGet_IsNotDetected()
    {
        var context = new DefaultHttpContext();
        context.Request.Method = HttpMethods.Get;
        context.Request.Headers.Connection = "keep-alive";
        Assert.False(UpgradeRequests.IsUpgradeRequest(context));
    }

    private sealed class FakeUpgradeFeature : IHttpUpgradeFeature
    {
        public FakeUpgradeFeature(bool upgradable) => IsUpgradableRequest = upgradable;
        public bool IsUpgradableRequest { get; }
        public Stream UpgradableRequestStream => Stream.Null;
        public Stream UpgradableResponseStream => Stream.Null;
        public Task<Stream> UpgradeAsync() => Task.FromResult(Stream.Null);
    }

    private sealed class FakeExtendedConnectFeature : IHttpExtendedConnectFeature
    {
        public bool IsExtendedConnect => true;
        public string? Protocol { get; set; } = "websocket";
        public string? Method { get; set; }
        public string? Scheme { get; set; }
        public string? Authority { get; set; }
        public CancellationToken ConnectCancellation { get; set; }
        public string? NegotiatedRequestProtocol { get; set; }
        public ValueTask<Stream> AcceptAsync() => new(Stream.Null);
    }
}
using System.Net.Http;
using CredProx;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Http;
using Microsoft.Extensions.Options;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// The shared <c>credprox-token</c> client: every registration call sets the
/// non-redirecting primary handler, overriding a redirecting one configured before it,
/// and the redirect guard is added exactly once however many registrations run.
/// </summary>
public sealed class CredProxTokenClientRegistrationTests
{
    private sealed class CapturingBuilder : HttpMessageHandlerBuilder
    {
        public override string? Name { get; set; }

        public override IList<DelegatingHandler> AdditionalHandlers { get; } = [];

        public override HttpMessageHandler PrimaryHandler { get; set; } = new HttpClientHandler();

        public override HttpMessageHandler Build() => PrimaryHandler;
    }

    private static CapturingBuilder Apply(IServiceCollection services)
    {
        using var provider = services.BuildServiceProvider();
        var options = provider.GetRequiredService<IOptionsMonitor<HttpClientFactoryOptions>>()
            .Get(CredProxHttpClientNames.TokenClient);
        var builder = new CapturingBuilder { Name = CredProxHttpClientNames.TokenClient };
        foreach (var action in options.HttpMessageHandlerBuilderActions)
        {
            action(builder);
        }

        return builder;
    }

    [Fact]
    public void RedirectingHandlerConfiguredBefore_IsOverridden()
    {
        var services = new ServiceCollection();
        services.AddHttpClient(CredProxHttpClientNames.TokenClient)
            .ConfigurePrimaryHttpMessageHandler(static () => new SocketsHttpHandler { AllowAutoRedirect = true });
        services.AddCredProxTokenClient();

        var builder = Apply(services);

        var primary = Assert.IsType<SocketsHttpHandler>(builder.PrimaryHandler);
        Assert.False(primary.AllowAutoRedirect);
    }

    [Fact]
    public void SecondRegistration_StillOverrides_ButAddsNoSecondGuard()
    {
        var services = new ServiceCollection();
        services.AddCredProxTokenClient();
        services.AddHttpClient(CredProxHttpClientNames.TokenClient)
            .ConfigurePrimaryHttpMessageHandler(static () => new SocketsHttpHandler { AllowAutoRedirect = true });
        services.AddCredProxTokenClient();

        var builder = Apply(services);

        var primary = Assert.IsType<SocketsHttpHandler>(builder.PrimaryHandler);
        Assert.False(primary.AllowAutoRedirect);
        Assert.Single(builder.AdditionalHandlers.OfType<RedirectRefusingHandler>());
        Assert.Single(builder.AdditionalHandlers.OfType<CredentialResponseSizeHandler>());
    }
}

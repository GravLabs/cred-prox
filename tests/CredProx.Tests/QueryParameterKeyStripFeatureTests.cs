using CredProx;
using CredProx.Abstractions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// Direct cells for the query-parameter key strip (M61). The encoded spelling of
/// the configured name must be removed exactly like the plain one — the strip
/// decodes the candidate name the way the request parser does. The two early
/// exits (an already-empty outbound query, and a query where no segment carries
/// the name) leave the outbound query byte-for-byte untouched.
/// </summary>
public sealed class QueryParameterKeyStripFeatureTests
{
    // A configured name may contain a dot (URL-unreserved); the caller can send
    // it percent-encoded, and the strip must still recognise it.
    private const string DottedName = "api.key";
    private const string KeyHash = "sha256:" +
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    private static DefaultHttpContext Start(string outboundQuery, string parameterName)
    {
        var context = new DefaultHttpContext();
        var state = new CredProxRequestState(context, new HttpRequestMessage())
        {
            OutboundQuery = outboundQuery
        };
        context.Features.Set(state);
        context.Features.Set(new CallerIdentity("app-a", "k1"));

        var config = new ConfigurationBuilder().AddInMemoryCollection(
            new Dictionary<string, string?>
            {
                ["CredProx:Callers:app-a:Keys:0:KeyId"] = "k1",
                ["CredProx:Callers:app-a:Keys:0:KeyHash"] = KeyHash,
                ["CredProx:Callers:app-a:QueryParameterName"] = parameterName,
            }).Build();
        var secretSource = new ConfigurationSecretSource(config);
        var registry = new CallerRegistryProvider(
            new CallerBinder(config, new SecretAccessorFactory(secretSource), []),
            secretSource,
            NullLogger<CallerRegistryProvider>.Instance);

        var services = new ServiceCollection();
        services.AddSingleton(registry);
        context.RequestServices = services.BuildServiceProvider();
        return context;
    }

    [Fact]
    public async Task EncodedConfiguredName_IsDecodedAndStripped()
    {
        var context = Start("?api%2Ekey=v", DottedName);

        await new QueryParameterKeyStripFeature().ApplyAsync(context, default);

        // The sole segment rode the encoded name: it goes, and the query is cleared.
        Assert.Null(context.Features.Get<CredProxRequestState>()!.OutboundQuery);
    }

    [Fact]
    public async Task BareQuestionMark_OutboundQueryUntouched()
    {
        var context = Start("?", DottedName);

        await new QueryParameterKeyStripFeature().ApplyAsync(context, default);

        Assert.Equal("?", context.Features.Get<CredProxRequestState>()!.OutboundQuery);
    }

    [Fact]
    public async Task NoSegmentCarriesTheName_QueryStaysByteForByte()
    {
        var context = Start("?other=1&plus=two+words", DottedName);

        await new QueryParameterKeyStripFeature().ApplyAsync(context, default);

        Assert.Equal("?other=1&plus=two+words",
            context.Features.Get<CredProxRequestState>()!.OutboundQuery);
    }
}

using CredProx;
using Microsoft.AspNetCore.Http;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// The one shape the raw-value arm exists for: a registered secret that contains '+',
/// echoed in the query in its raw form. The decoded arm replaces '+' with ' ' before
/// matching, so ONLY the raw arm can see this. Base64 secrets (client secrets,
/// assertions, login passwords) routinely contain '+'. This is a permanent pin:
/// deleting the raw arm must cost a test, not ride through CI green.
/// </summary>
public sealed class ReviewProbePlusTests
{
    private const string Secret = "a+b/c==BASE64SHAPE";

    [Theory]
    [InlineData("https://id.example/authorize?state=" + Secret)]        // raw, '+' untouched
    [InlineData("https://id.example/authorize?state=x" + Secret)]      // embedded in a longer value
    public void PlusBearingSecret_EchoedRaw_IsDropped(string url)
    {
        var context = new DefaultHttpContext();
        CredProxInjectedSecrets.GetOrCreate(context).Register(Secret);
        var relayed = ConsentUrlSanitizer.Sanitize(context, new object(), url, out _);
        Assert.Null(relayed); // dies under a mutant that drops the raw arm
    }
}

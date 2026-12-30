using System.Security.Claims;
using System.Text.Encodings.Web;
using CredProx;
using CredProx.Abstractions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// A presented caller token that fails validation (bad signature, wrong audience, expired)
/// is a refusal, so no later authenticator is consulted. A request with no token is still
/// no credential, so the next authenticator gets its turn.
/// </summary>
public sealed class CallerTokenInvalidTokenTests
{
    private const string OutcomeHeader = "X-Test-Outcome";

    private sealed class StubMapper : ICallerTokenMapper
    {
        public CallerTokenMapping? MapToken(ClaimsPrincipal principal) => null;
    }

    // Stands in for the JWT bearer handler: "fail" is a presented token that did not
    // validate, anything else is no token at all.
    private sealed class StubTokenHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder)
        : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
    {
        protected override Task<AuthenticateResult> HandleAuthenticateAsync() =>
            Task.FromResult(Request.Headers[OutcomeHeader] == "fail"
                ? AuthenticateResult.Fail("IDX10503: Signature validation failed.")
                : AuthenticateResult.NoResult());
    }

    private static DefaultHttpContext Context(string outcome)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddAuthentication()
            .AddScheme<AuthenticationSchemeOptions, StubTokenHandler>(CallerTokenOptions.Scheme, _ => { });
        services.AddSingleton<ICallerTokenMapper, StubMapper>();
        var context = new DefaultHttpContext { RequestServices = services.BuildServiceProvider() };
        context.Request.Headers[OutcomeHeader] = outcome;
        return context;
    }

    [Fact]
    public async Task PresentedTokenThatFailsValidation_IsRefused()
    {
        var result = await new CallerTokenAuthenticator(TimeProvider.System)
            .AuthenticateAsync(Context("fail"), CancellationToken.None);

        Assert.Equal(CallerAuthenticationOutcome.Refused, result.Outcome);
        Assert.Null(result.Identity);
    }

    [Fact]
    public async Task NoToken_IsStillNoCredential()
    {
        var result = await new CallerTokenAuthenticator(TimeProvider.System)
            .AuthenticateAsync(Context("none"), CancellationToken.None);

        Assert.Equal(CallerAuthenticationOutcome.NoCredential, result.Outcome);
    }
}

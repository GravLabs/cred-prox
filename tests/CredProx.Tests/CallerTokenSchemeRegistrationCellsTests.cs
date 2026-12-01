using System.Security.Claims;
using CredProx;
using CredProx.Abstractions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace CredProx.Tests;

// M56-1b area-2 unit-3 carrier (STAGED — enters the tree only when no battery is in
// flight). Kills the sole (a) survivor of the area-2 identity leg: the scheme-registration
// guard at CallerTokenAuthenticator.cs:41-45 (:41 Logical `||` -> `&&`). The comment at
// :36-39 makes the scheme registration — not the mapper — the admissibility gate, and a
// scheme nobody registered must be a refusal, not the 500-shaped failure of the stock
// authenticate path. RED-on-mutant contract: with `&&` the guard falls through (provider
// present, scheme absent) to context.AuthenticateAsync at :53, which throws instead of
// returning NoCredential in this minimal provider — a WRONG/ABSENT failure here is a
// contract violation: stop and ping the checker pre-commit. In this provider the stock
// AuthenticationService answers the unregistered scheme with InvalidOperationException —
// the 500-shaped failure the source comment forbids as an outcome. (First draft built the
// scheme provider by hand; .NET 10 has no 2-arg AuthenticationSchemeProvider ctor, so the
// cell now uses the real AddAuthentication() registration WITHOUT adding any scheme —
// exactly the unregistered-scheme state the guard gates on.)
// Deliberate non-cell: the sibling arm (scheme provider itself absent) is unreachable —
// RequestServices null dereferences at :40 in the ORIGINAL too (driver-unreachable, the
// P5b rule); documented in the report instead.
public sealed class CallerTokenSchemeRegistrationCellsTests
{
    private sealed class StubMapper : ICallerTokenMapper
    {
        public CallerTokenMapping? MapToken(ClaimsPrincipal principal) => null;
    }

    private static ServiceProvider BuildServicesWithoutCallerTokenScheme()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddAuthentication();
        services.AddSingleton<ICallerTokenMapper, StubMapper>();
        return services.BuildServiceProvider();
    }

    [Fact]
    public async Task UnregisteredCallerTokenScheme_RefusedAsNoCredential()
    {
        var context = new DefaultHttpContext
        {
            RequestServices = BuildServicesWithoutCallerTokenScheme(),
        };

        var authenticator = new CallerTokenAuthenticator(TimeProvider.System);
        var result = await authenticator.AuthenticateAsync(context, CancellationToken.None);

        Assert.Equal(CallerAuthenticationOutcome.NoCredential, result.Outcome);
        Assert.Null(result.Identity);
    }
}

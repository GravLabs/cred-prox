using System.Collections.Concurrent;
using System.Text;

// The stand-in vendor behind the SaaSConnector example: one tenant per customer, each with
// its own OAuth client, its own data and its own token namespace. Tokens are deliberately
// shaped tok-<tenant>-<n> and a tenant only accepts its own prefix, so a token minted for
// one customer cannot read another's data even when offered. The journal records every
// request it sees (method, path, Authorization, and the X-Customer header it received -
// the proxy must always strip it) - the isolation witness the smoke cells read;
// it holds only demo values by construction.
var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

// The customers this vendor instance serves. The secrets are the demo values the sample's
// appsettings declares for the matching clients - never real credentials.
var tenants = new Dictionary<string, string>(StringComparer.Ordinal)
{
    ["acme"] = "change-me-acme",
    ["globex"] = "change-me-globex",
    ["initech"] = "change-me-initech",
};
var tokenSequences = new ConcurrentDictionary<string, int>();
var journal = new List<string>();
var journalLock = new object();

app.Use(async (context, next) =>
{
    var customer = context.Request.Headers["X-Customer"].ToString();
    lock (journalLock)
    {
        journal.Add(
            $"{context.Request.Method} {context.Request.Path} | " +
            $"{context.Request.Headers.Authorization} | X-Customer:{customer}");
    }

    await next(context);
});

app.MapPost("/{tenant}/oauth/token", async (string tenant, HttpContext context) =>
{
    if (!tenants.TryGetValue(tenant, out var expectedSecret))
    {
        return Results.Json(new { error = "invalid_client" },
            statusCode: StatusCodes.Status400BadRequest);
    }

    var form = await context.Request.ReadFormAsync(context.RequestAborted);
    // RFC 6749 allows both client-auth shapes; CredProx's OAuthClientCredentials
    // default is the Basic header with the form carrying only grant_type/scope,
    // with client_id/client_secret form fields as the alternative.
    string? clientId;
    string? clientSecret;
    var auth = context.Request.Headers.Authorization.ToString();
    if (auth.StartsWith("Basic ", StringComparison.Ordinal))
    {
        var pair = string.Empty;
        try
        {
            pair = Encoding.UTF8.GetString(Convert.FromBase64String(auth["Basic ".Length..]));
        }
        catch (FormatException)
        {
            // falls through to the mismatch below
        }

        var colon = pair.IndexOf(':');
        clientId = colon < 0 ? null : pair[..colon];
        clientSecret = colon < 0 ? null : pair[(colon + 1)..];
    }
    else
    {
        clientId = (string?)form["client_id"];
        clientSecret = (string?)form["client_secret"];
    }

    if ((string?)form["grant_type"] != "client_credentials"
        || clientId != $"saas-{tenant}"
        || clientSecret != expectedSecret)
    {
        return Results.Json(new { error = "invalid_client" },
            statusCode: StatusCodes.Status400BadRequest);
    }

    var seq = tokenSequences.AddOrUpdate(tenant, 1, (_, value) => value + 1);
    return Results.Json(new { access_token = $"tok-{tenant}-{seq}", token_type = "Bearer", expires_in = 3600 });
});

app.MapGet("/{tenant}/api/data", (string tenant, HttpContext context) =>
{
    if (!tenants.ContainsKey(tenant))
    {
        return Results.NotFound();
    }

    var auth = context.Request.Headers.Authorization.ToString();
    return auth.StartsWith($"Bearer tok-{tenant}-", StringComparison.Ordinal)
        ? Results.Json(new { tenant })
        : Results.Unauthorized();
});

app.MapGet("/journal", () =>
{
    lock (journalLock)
    {
        return Results.Json(journal.ToArray());
    }
});

app.MapPost("/journal/reset", () =>
{
    lock (journalLock)
    {
        journal.Clear();
    }

    return Results.Ok();
});

app.Run();

using System.Collections.Concurrent;

// The paged vendor: a client-credentials token endpoint that issues numbered bearer
// tokens, a three-page item list joined by RFC 8288 Link: rel="next" headers, and a
// journal of every data request with the credential it carried — the witness that each
// page was fetched with the proxy's credential. Pages refuse a missing, unknown or
// expired token with 401, the way a real vendor does.
var builder = WebApplication.CreateBuilder(args);

var clientId = builder.Configuration["Stub:ClientId"]!;
var clientSecret = builder.Configuration["Stub:ClientSecret"]!;
const int PageCount = 3;
const int PageSize = 3;

var issued = new ConcurrentDictionary<string, bool>(); // token -> expired
var tokenCount = 0;
var expireAfterPage = 0; // 0: tokens never expire
var journal = new ConcurrentQueue<JournalEntry>();

var app = builder.Build();

app.MapPost("/oauth/token", async (HttpContext context) =>
{
    var form = await context.Request.ReadFormAsync();
    if (form["grant_type"] != "client_credentials"
        || form["client_id"] != clientId
        || form["client_secret"] != clientSecret)
    {
        return Results.Json(new { error = "invalid_client" }, statusCode: StatusCodes.Status400BadRequest);
    }

    var token = $"pg-token-{Interlocked.Increment(ref tokenCount)}";
    issued[token] = false;
    return Results.Json(new { access_token = token, token_type = "Bearer", expires_in = 3600 });
});

// The paged list. Page 1 links to page 2 absolutely, page 2 to page 3 relatively (both
// are legal RFC 8288 targets). Page 2's last item reflects the Authorization header it
// received, the way a verbose vendor echoes a credential: the proxy's scrubber must
// redact it before the merged response reaches the caller.
app.MapGet("/items", (HttpContext context, int? page) =>
{
    var number = page ?? 1;
    if (Authorize(context, number) is { } refusal)
    {
        return refusal;
    }

    if (number < PageCount)
    {
        var next = number == 1
            ? $"<{context.Request.Scheme}://{context.Request.Host}/items?page=2>; rel=\"next\""
            : $"</items?page={number + 1}>; rel=\"next\"";
        context.Response.Headers.Append("Link", next);
    }

    var items = Enumerable.Range((number - 1) * PageSize + 1, PageSize)
        .Select(id => (object)new { id, page = number })
        .ToList();
    if (number == 2)
    {
        items[^1] = new { id = number * PageSize, page = number, seen = context.Request.Headers.Authorization.ToString() };
    }

    return Results.Json(new { items });
});

// A page 1 whose next link points at the same stand-in under another host name: a
// different origin, which the proxy must refuse rather than follow.
app.MapGet("/offorigin", (HttpContext context) =>
{
    if (Authorize(context, 1) is { } refusal)
    {
        return refusal;
    }

    context.Response.Headers.Append(
        "Link", $"<http://127.0.0.1:{context.Request.Host.Port}/items?page=2>; rel=\"next\"");
    return Results.Json(new { items = new[] { new { id = 1, page = 1 } } });
});

// A walk whose second page fails: the proxy returns that page's error, not page 1.
app.MapGet("/broken", (HttpContext context, int? page) =>
{
    if (Authorize(context, page ?? 1) is { } refusal)
    {
        return refusal;
    }

    if (page is null)
    {
        context.Response.Headers.Append("Link", "</broken?page=2>; rel=\"next\"");
        return Results.Json(new { items = new[] { new { id = 1, page = 1 } } });
    }

    return Results.Text("vendor maintenance", "text/plain", statusCode: StatusCodes.Status503ServiceUnavailable);
});

// A single object for the example response feature to rename a field of.
app.MapGet("/me", (HttpContext context) =>
    Authorize(context, 1) ?? Results.Json(new { id = 7, full_name = "Ada Lovelace" }));

app.MapGet("/__journal", () => journal.ToArray());
app.MapGet("/__tokens", () => Volatile.Read(ref tokenCount));

// Expire the token that fetched page N right after serving it, so the next page is
// refused once and the proxy must refresh mid-walk. 0 turns expiry off.
app.MapPost("/__expire-after", (int page) =>
{
    Volatile.Write(ref expireAfterPage, page);
    return Results.NoContent();
});

app.MapPost("/__reset", () =>
{
    journal.Clear();
    Volatile.Write(ref expireAfterPage, 0);
    return Results.NoContent();
});

app.Run();
return 0;

IResult? Authorize(HttpContext context, int page)
{
    var authorization = context.Request.Headers.Authorization.ToString();
    var token = authorization.StartsWith("Bearer ", StringComparison.Ordinal) ? authorization["Bearer ".Length..] : "";
    var valid = issued.TryGetValue(token, out var expired) && !expired;
    journal.Enqueue(new JournalEntry(
        context.Request.Path,
        context.Request.QueryString.Value ?? "",
        context.Request.Host.Value ?? "",
        authorization,
        context.Request.Headers["X-Api-Version"].ToString(),
        valid));

    if (!valid)
    {
        return Results.Json(new { error = "invalid_token" }, statusCode: StatusCodes.Status401Unauthorized);
    }

    if (page == Volatile.Read(ref expireAfterPage))
    {
        issued[token] = true; // this page is served; the next request with this token is not
        Volatile.Write(ref expireAfterPage, 0);
    }

    return null;
}

internal sealed record JournalEntry(string Path, string Query, string Host, string Authorization, string ApiVersion, bool Authorized);

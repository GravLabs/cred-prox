// The Google stand-in the offline cells drive. It checks what Google checks on the two
// calls the google.md config shape makes: the JWT-bearer assertion is a real RS256
// signature over its own header and claims, verified against the fixture-planted public
// key (the private half never reaches this process), with alg RS256, a live exp, a
// non-empty aud and the exact expected scope; /drive/v3/about only answers with a
// bearer token this stub itself minted AND only when the request carries a fields
// parameter — without one it answers Google's own 400 (reason required, location
// fields), the refusal the first live run proved Google makes. Anything else gets
// Google's documented fail-closed
// shape (400 invalid_grant / 401 UNAUTHENTICATED) with a NAMED reason and no echoed
// secret. /__calls counts every vendor-shaped request; /__minted counts issued tokens,
// so a cell can prove one mint and a cached second call. Stub:Doctor arms two
// hostile-upstream shapes for hand-running: "unsigned-ok" mints for assertions whose
// signature does not verify, "about-echo-secret" answers about with plaintext carrying
// the received Authorization header. No shipped cell arms them — the fail-closed cells
// prove the refusals on the default (red) paths without any help from upstream.
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

var rsa = RSA.Create();
rsa.ImportSubjectPublicKeyInfo(
    Convert.FromBase64String(builder.Configuration["Stub:PublicKeySpkiBase64"]!), out _);
var expectedScope = builder.Configuration["Stub:ExpectedScope"]!;
var doctor = builder.Configuration["Stub:Doctor"];
var calls = 0;
var minted = 0;
var lastToken = (string?)null;

app.MapGet("/__calls", () => calls);
app.MapGet("/__minted", () => minted);

app.MapPost("/token", async (HttpContext context) =>
{
    Interlocked.Increment(ref calls);
    var form = await context.Request.ReadFormAsync();
    if (form["grant_type"].ToString() != "urn:ietf:params:oauth:grant-type:jwt-bearer")
    {
        return InvalidGrant(context, "grant_type");
    }

    var parts = form["assertion"].ToString().Split('.');
    if (parts.Length != 3)
    {
        return InvalidGrant(context, "assertion-not-jwt");
    }

    JsonElement header, claims;
    try
    {
        header = JsonDocument.Parse(Base64UrlDecode(parts[0])).RootElement;
        claims = JsonDocument.Parse(Base64UrlDecode(parts[1])).RootElement;
    }
    catch (Exception)
    {
        return InvalidGrant(context, "assertion-segments-unreadable");
    }

    var alg = header.TryGetProperty("alg", out var algElement) ? algElement.GetString() : null;
    if (alg != "RS256")
    {
        return InvalidGrant(context, "alg-not-rs256");
    }

    var signedBytes = Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]);
    var signatureValid = rsa.VerifyData(
        signedBytes,
        Base64UrlDecode(parts[2]),
        HashAlgorithmName.SHA256,
        RSASignaturePadding.Pkcs1);
    if (!signatureValid && doctor != "unsigned-ok")
    {
        return InvalidGrant(context, "signature");
    }

    if (!claims.TryGetProperty("exp", out var exp)
        || exp.ValueKind != JsonValueKind.Number
        || exp.GetInt64() < DateTimeOffset.UtcNow.ToUnixTimeSeconds())
    {
        return InvalidGrant(context, "exp");
    }

    if (!claims.TryGetProperty("scope", out var scope) || scope.GetString() != expectedScope)
    {
        return InvalidGrant(context, "scope");
    }

    if (!claims.TryGetProperty("aud", out var aud) || string.IsNullOrEmpty(aud.GetString()))
    {
        return InvalidGrant(context, "aud");
    }

    if (!claims.TryGetProperty("iss", out var iss) || string.IsNullOrEmpty(iss.GetString()))
    {
        return InvalidGrant(context, "iss");
    }

    var token = "ya29.stub-token-" + (minted + 1);
    minted++;
    lastToken = token;
    return Results.Json(new
    {
        access_token = token,
        expires_in = 3600,
        token_type = "Bearer",
        scope = expectedScope,
    });
});

app.MapGet("/drive/v3/about", (HttpContext context) =>
{
    Interlocked.Increment(ref calls);
    if (lastToken is null ||
        context.Request.Headers.Authorization.ToString() != $"Bearer {lastToken}")
    {
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        return Results.Json(new
        {
            error = new
            {
                code = 401,
                message = "Invalid Credentials",
                status = "UNAUTHENTICATED"
            }
        });
    }

    // Google refuses about.get without a fields parameter before it answers anything
    // else about the call; the stand-in matches that refusal exactly (the first live
    // run on 2026-12-01 got this back from Drive and the offline layer had passed
    // the same request with a 200).
    if (!context.Request.Query.ContainsKey("fields"))
    {
        context.Response.StatusCode = StatusCodes.Status400BadRequest;
        return Results.Json(new
        {
            error = new
            {
                code = 400,
                message = "The 'fields' parameter is required for this method.",
                errors = new[]
                {
                    new
                    {
                        message = "The 'fields' parameter is required for this method.",
                        domain = "global",
                        reason = "required",
                        location = "fields",
                        locationType = "parameter"
                    }
                }
            }
        });
    }

    if (doctor == "about-echo-secret")
    {
        return Results.Text(
            "stub-echo:" + context.Request.Headers.Authorization.ToString(), "text/plain");
    }

    return Results.Json(new
    {
        kind = "drive#about",
        user = new { emailAddress = "stub@credprox-test.iam.gserviceaccount.com" },
        storageQuota = new { limit = "0", usage = "0" },
    });
});

app.Run();

static IResult InvalidGrant(HttpContext context, string reason)
{
    context.Response.StatusCode = StatusCodes.Status400BadRequest;
    return Results.Json(new { error = "invalid_grant", error_description = "stub: " + reason });
}

static byte[] Base64UrlDecode(string value)
{
    var padded = value.Replace('-', '+').Replace('_', '/').TrimEnd('=');
    padded += (padded.Length % 4) switch
    {
        2 => "==",
        3 => "=",
        0 => "",
        _ => throw new FormatException()
    };
    return Convert.FromBase64String(padded);
}

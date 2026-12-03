using System.Security.Cryptography;
using System.Text;

// The offline world of the WorkloadIdentityFederation sample, in one process: an
// OIDC stand-in that issues the "platform token" (it holds the issuer's private
// half, exactly as a real issuer does), an Entra stand-in that plays the tenant's
// client-assertion exchange (it verifies the presentation the way Entra does —
// RS256 signature against that issuer's key, iss, aud, exp — and refuses anything
// else), and the vendor whose Authorization header is echoed for the scrubber
// witness. Nothing here is a secret: the driving fixture generates the key pair
// per run and hands it over through the environment.
var builder = WebApplication.CreateBuilder(args);

var oidcKeyPem = builder.Configuration["Stub:OidcKey"]
    ?? throw new InvalidOperationException("Stub:OidcKey (the issuer private key, PEM) is required");
var issuer = builder.Configuration["Stub:Issuer"] ?? "https://localhost:8099";
var accessToken = builder.Configuration["Stub:AccessToken"] ?? "wif-stub-access";
var oidcKey = RSA.Create();
oidcKey.ImportFromPem(oidcKeyPem);

// What the OIDC stand-in stamps on its NEXT issued platform token: good, expired
// or wrong-audience — the ways a misconfigured federation actually breaks.
var mode = "good";
var oidcCalls = 0;
var entraCalls = 0;
var vendorCalls = 0;
// Witnesses for the last assertion presented at the token endpoint (never the
// token values themselves).
var lastSignatureOk = false;
var lastIssuerOk = false;
var lastAudienceOk = false;
var lastLifetimeOk = false;
var lastGrantOk = false;
var lastAudience = "";

var app = builder.Build();

// The runner's OIDC service: mint the platform token. The mode decides the claims,
// so a cell can hand the host an expired or wrong-audience token — what a wrong
// federation subject or a stuck clock looks like on the wire.
app.MapGet("/oidc", () =>
{
    Interlocked.Increment(ref oidcCalls);
    var current = Volatile.Read(ref mode);
    var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    var audience = current == "wrong-audience" ? "api://not-the-azure-audience" : "api://AzureADTokenExchange";
    var expires = current == "expired" ? now - 60 : now + 300;
    var header = B64("""{"alg":"RS256","typ":"JWT"}"""u8.ToArray());
    var payload = B64(Encoding.UTF8.GetBytes(
        $$"""{"iss":"{{issuer}}","aud":"{{audience}}","sub":"repo:GravLabs/cred-prox:environment:workload-identity-demo","iat":{{now}},"exp":{{expires}}}"""));
    var signingInput = Encoding.ASCII.GetBytes(header + "." + payload);
    var signature = B64(oidcKey.SignData(signingInput, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
    return Results.Json(new { value = $"{header}.{payload}.{signature}" });
});

// Entra's token endpoint for one tenant: the client-assertion grant. The
// signature check below is why an "ok" witness is worth something — the
// stand-in verifies the platform token the real verifier does, so a cell passes
// only when the host presented a genuine, issuer-signed assertion.
app.MapPost("/{tenant}/oauth2/v2.0/token", async (HttpContext context) =>
{
    Interlocked.Increment(ref entraCalls);
    var form = await context.Request.ReadFormAsync();
    var grantOk = form["grant_type"].ToString() == "client_credentials"
        && form["client_assertion_type"].ToString() == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
    var assertion = form["client_assertion"].ToString();
    var parts = assertion.Split('.');
    var signatureOk = false;
    var issuerOk = false;
    var audienceOk = false;
    var lifetimeOk = false;
    var audienceValue = "";
    if (parts.Length == 3)
    {
        try
        {
            var signingInput = Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]);
            signatureOk = oidcKey.VerifyData(
                signingInput, FromB64(parts[2]), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using var payload = System.Text.Json.JsonDocument.Parse(
                Encoding.UTF8.GetString(FromB64(parts[1])));
            var root = payload.RootElement;
            audienceValue = root.GetProperty("aud").GetString() ?? "";
            issuerOk = root.GetProperty("iss").GetString() == issuer;
            audienceOk = audienceValue == "api://AzureADTokenExchange";
            lifetimeOk = root.GetProperty("exp").GetInt64() > DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException
                                       or System.Text.Json.JsonException or InvalidOperationException)
        {
            // A malformed assertion is simply a refusal; the witnesses say which.
        }
    }

    Volatile.Write(ref lastSignatureOk, signatureOk);
    Volatile.Write(ref lastIssuerOk, issuerOk);
    Volatile.Write(ref lastAudienceOk, audienceOk);
    Volatile.Write(ref lastLifetimeOk, lifetimeOk);
    Volatile.Write(ref lastGrantOk, grantOk);
    Volatile.Write(ref lastAudience, audienceValue);

    context.Response.ContentType = "application/json";
    if (!grantOk || !signatureOk || !issuerOk || !audienceOk || !lifetimeOk)
    {
        // Entra's shape for a rejected federation: a 401 problem, never a hint at
        // what the caller could change to get in.
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        await context.Response.WriteAsync(
            """{"error":"invalid_client","error_description":"AADSTS7000222: the provided client secret/assertion is invalid."}""");
        return;
    }

    await context.Response.WriteAsync(
        $$"""{"token_type":"Bearer","expires_in":3600,"access_token":"{{accessToken}}"}""");
});

// The vendor: echoes the Authorization it received as JSON — the reflecting
// response the proxy's response scrubber must redact caller-side.
app.MapGet("/data", (HttpContext context) =>
{
    Interlocked.Increment(ref vendorCalls);
    return Results.Json(new { authorization = context.Request.Headers.Authorization.ToString() });
});

// Answers "ok" only when the Authorization is byte-exactly the bearer-prefixed
// exchanged access token — the witness that the token reached the vendor, which
// the redacted echo cannot show. A mismatch reports only its length, never the value.
app.MapGet("/exact", (HttpContext context) =>
{
    Interlocked.Increment(ref vendorCalls);
    var header = context.Request.Headers.Authorization.ToString();
    return Results.Text(header == $"Bearer {accessToken}" ? "ok" : $"mismatch len={header.Length}", "text/plain");
});

// Counters and the assertion witness — the stand-in's own evidence routes, kept
// out of the vendor's journal so readiness probes and witnesses never move a cell's
// own counts.
app.MapGet("/__calls", () => Results.Text(Volatile.Read(ref entraCalls).ToString(), "text/plain"));
app.MapGet("/__oidc-calls", () => Results.Text(Volatile.Read(ref oidcCalls).ToString(), "text/plain"));
app.MapGet("/__vendor-calls", () => Results.Text(Volatile.Read(ref vendorCalls).ToString(), "text/plain"));
app.MapGet("/__mode/{next}", (string next) =>
{
    if (next is not ("good" or "expired" or "wrong-audience"))
    {
        return Results.BadRequest("bad mode");
    }

    Volatile.Write(ref mode, next);
    return Results.Text("ok", "text/plain");
});
app.MapGet("/__witness", () => Results.Json(new
{
    signature = Volatile.Read(ref lastSignatureOk),
    issuer = Volatile.Read(ref lastIssuerOk),
    audience = Volatile.Read(ref lastAudienceOk),
    lifetime = Volatile.Read(ref lastLifetimeOk),
    grant = Volatile.Read(ref lastGrantOk),
    presentedAudience = Volatile.Read(ref lastAudience),
}));

app.Run();
return 0;

static string B64(byte[] data) =>
    Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

static byte[] FromB64(string part) =>
    Convert.FromBase64String(part.Replace('-', '+').Replace('_', '/') + new string('=', (4 - part.Length % 4) % 4));

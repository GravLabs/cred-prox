// The Azure Data Factory example host. A Data Factory pipeline calls this gateway
// with the factory's own managed identity; CredProx validates that token as a
// caller token, an app role picks which vendor route the pipeline may call, and
// CredProx performs the vendor's auth: a session login exchange on /records and
// OAuth client credentials with one client certificate on BOTH hops on /orders.
// No vendor secret lives in the factory. See README.md.
var builder = WebApplication.CreateBuilder(args);

// The mTLS vendor needs a client certificate as a key-per-file secret written by
// generate-certs.sh (file secrets.d/CredProx__Secrets__vendorClientCert), the
// same format the ADP sample uses.
builder.Configuration.AddKeyPerFile(
    Path.Combine(builder.Environment.ContentRootPath, "secrets.d"), optional: true);
builder.Configuration.AddEnvironmentVariables();
builder.Configuration.AddCommandLine(args);

if (string.IsNullOrWhiteSpace(builder.Configuration["CredProx:Secrets:vendorClientCert"]))
{
    throw new InvalidOperationException(
        "the mTLS vendor needs a client certificate: run ./generate-certs.sh to write " +
        "secrets.d/CredProx__Secrets__vendorClientCert, or set the environment variable " +
        "CredProx__Secrets__vendorClientCert to a base64 passwordless PFX.");
}

builder.Services.AddCredProx(builder.Configuration)
    .AddIdentity()
    .AddOperations();
builder.Services.AddRouting();
builder.Services.AddReverseProxy()
    .LoadFromConfig(builder.Configuration.GetSection("ReverseProxy"))
    .AddCredProx();

var app = builder.Build();
app.MapReverseProxy();
app.Run();

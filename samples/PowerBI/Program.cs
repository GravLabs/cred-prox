using CredProx;

var builder = WebApplication.CreateBuilder(args);

// The data-analyst gateway: a Power Query report authenticates with its own caller
// API key, and CredProx performs the vendor's session login on every page call.
// The report never holds the vendor password, and the caller key is stripped before
// forwarding.

// AddCredProx registers the core defaults; a caller key hash under CredProx:Callers
// arms the caller-key scheme with no extra call.
builder.Services.AddCredProx(builder.Configuration);

builder.Services.AddRouting();
builder.Services.AddReverseProxy()
    .LoadFromConfig(builder.Configuration.GetSection("ReverseProxy"))
    .AddCredProx();

var app = builder.Build();

app.MapReverseProxy();
app.Run();

using CredProx;
// The CredProx host of the WebSocketEcho example: a WebSocket handshake and the
// socket behind it pass through the proxy like any other request - caller
// authentication, the operation allow-list and the credential attach all run on
// the upgrade request - while the frames on the open socket are the tunnel's own
// business, which the production guide states plainly. Scrubbing is off here on
// purpose: with it on the proxy refuses the upgrade instead of silently leaving
// the frames unredacted.
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddCredProx(builder.Configuration);
builder.Services.AddReverseProxy()
    .LoadFromConfig(builder.Configuration.GetSection("ReverseProxy"))
    .AddCredProx();
var app = builder.Build();
app.MapReverseProxy();
app.Run();
return 0;
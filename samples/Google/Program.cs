// The Google harness host: the same minimal CredProx host the QuickStart sample
// shows, with NO baseline appsettings so every CredProx key the fixture or a
// live run supplies comes from the environment exactly as docs/vendors/google.md
// documents it in its config block. The offline scaffold and the live cell drive
// this one host; what differs between them is which values the runner exports, not
// what the app contains.
var builder = WebApplication.CreateBuilder(args);

// JwtAssertion is registered by the Identity package's AddIdentity(), chained on
// AddCredProx exactly as the other JwtAssertion hosts do it.
builder.Services.AddCredProx(builder.Configuration)
    .AddIdentity();

builder.Services.AddRouting();
builder.Services.AddReverseProxy()
    .LoadFromConfig(builder.Configuration.GetSection("ReverseProxy"))
    .AddCredProx();

var app = builder.Build();

app.MapReverseProxy();
app.Run();

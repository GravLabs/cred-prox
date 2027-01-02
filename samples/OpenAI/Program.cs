// The OpenAI harness host: the QuickStart-shaped CredProx host plus Operations
// (which carries usage metering), with NO baseline appsettings so every CredProx
// key the fixture or a live run supplies comes from the environment exactly as
// docs/vendors/openai.md documents it in its config block. The offline scaffold and
// the live cells drive
// this one host; what differs between them is which values the runner exports, not
// what the app contains.
using OpenTelemetry;
using OpenTelemetry.Exporter;
using OpenTelemetry.Metrics;
var builder = WebApplication.CreateBuilder(args);

// AddOperations arms the per-caller operation allow-list and usage metering: the
// meter reads credprox.usage.* on routes that opted in with the CredProx.AI.Usage
// metadata. Metrics:Console switches to the console exporter so a local or offline
// run sees the counters without a collector.
builder.Services.AddCredProx(builder.Configuration)
    .AddOperations()
        .AddAi();
builder.Services.AddOpenTelemetry().WithMetrics(metrics =>
{
    metrics.AddMeter("CredProx");
    if (builder.Configuration.GetSection("Metrics").GetValue("Console", false))
    {
        metrics.AddConsoleExporter();
    }
});

builder.Services.AddRouting();
builder.Services.AddReverseProxy()
    .LoadFromConfig(builder.Configuration.GetSection("ReverseProxy"))
    .AddCredProx();

var app = builder.Build();

app.MapReverseProxy();
app.Run();

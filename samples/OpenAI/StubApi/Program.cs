// The OpenAI stand-in the offline cells drive. Like the AiGateway stub it refuses
// requests that did not arrive with the provider key it expects (the check the real
// provider makes, in OpenAI's documented error shape), it answers the three shapes the
// openai.md config drives - GET /v1/models, a small non-stream chat completion with a
// usage block, and a streamed completion whose final data event carries the usage object
// before [DONE], exactly as stream_options.include_usage sends it - and /__calls counts
// hits so a keyless caller can be shown to move nothing. The usage numbers are fixed and
// named so a cell can assert the credprox.usage.input_tokens / output_tokens meters
// record exactly them for that route. Stub:Doctor arms the RED and reflection shapes:
// "usage-absent" drops the usage event (the RED shape for the metering cell);
// "echo-key" reflects the received Authorization header into the models body, the
// hostile-upstream shape the redaction cell asserts CredProx scrubs out. Without a
// doctor the response body echoes nothing secret.
using System.Text.Json;

var builder = WebApplication.CreateBuilder(args);

// The real API pretty-prints its JSON bodies (the first live run, 2026-12-01,
// got "object": "list" with a space), so the stand-in does the same: a
// formatting-dependent assertion fails offline instead of passing on a shape
// the vendor never sends. The hand-written SSE data lines below stay compact —
// that is how a real stream sends them.
builder.Services.Configure<Microsoft.AspNetCore.Http.Json.JsonOptions>(
    options => options.SerializerOptions.WriteIndented = true);

var app = builder.Build();

var providerKey = builder.Configuration["Stub:ProviderKey"]!;
var doctor = builder.Configuration["Stub:Doctor"];
var calls = 0;

app.MapGet("/__calls", () => calls);

app.MapGet("/v1/models", (HttpContext context) =>
{
    Interlocked.Increment(ref calls);
    if (!HasKey(context))
    {
        return Unauthorized(context);
    }

    if (doctor == "echo-key")
    {
        // the reflection a hostile or broken upstream can do with the bearer value;
        // the redaction cell asserts CredProx keeps it out of what the caller sees
        return Results.Json(new
        {
            @object = "list",
            data = new[] { new { id = "stub-mini", @object = "model", owned_by = "stub" } },
            stub_saw_authorization = context.Request.Headers.Authorization.ToString(),
        });
    }

    return Results.Json(new
    {
        @object = "list",
        data = new[] { new { id = "stub-mini", @object = "model", owned_by = "stub" } },
    });
});

app.MapPost("/v1/chat/completions", async (HttpContext context) =>
{
    Interlocked.Increment(ref calls);
    if (!HasKey(context))
    {
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        var denied =
            """{"error":{"message":"Incorrect API key provided","type":"invalid_request_error"}}""";
        await context.Response.WriteAsync(denied);
        return;
    }

    using var request = await JsonDocument.ParseAsync(context.Request.Body);
    var stream = request.RootElement.TryGetProperty("stream", out var s)
        && s.GetBoolean();
    var model = request.RootElement.TryGetProperty("model", out var m)
        ? m.GetString() : "stub-mini";

    if (!stream)
    {
        await context.Response.WriteAsJsonAsync(new
        {
            id = "chatcmpl-stub-1",
            @object = "chat.completion",
            model,
            choices = new[]
            {
                new
                {
                    index = 0,
                    message = new { role = "assistant", content = "stub" },
                    finish_reason = "stop",
                },
            },
            usage = new { prompt_tokens = 7, completion_tokens = 5, total_tokens = 12 },
        });
        return;
    }

    context.Response.ContentType = "text/event-stream";
    context.Response.Headers.CacheControl = "no-cache";
    await WriteEventAsync("data: " + JsonSerializer.Serialize(new
    {
        id = "chatcmpl-stub-2",
        @object = "chat.completion.chunk",
        model,
        choices = new[] { new { index = 0, delta = new { role = "assistant", content = "stub" } } },
    }));
    await WriteEventAsync("data: " + JsonSerializer.Serialize(new
    {
        id = "chatcmpl-stub-2",
        @object = "chat.completion.chunk",
        model,
        choices = new[] { new { index = 0, delta = new { }, finish_reason = "stop" } },
    }));
    if (doctor != "usage-absent")
    {
        await WriteEventAsync("data: " + JsonSerializer.Serialize(new
        {
            id = "chatcmpl-stub-2",
            @object = "chat.completion.chunk",
            model,
            choices = Array.Empty<object>(),
            usage = new { prompt_tokens = 7, completion_tokens = 5, total_tokens = 12 },
        }));
    }

    await WriteEventAsync("data: [DONE]");

    async Task WriteEventAsync(string data)
    {
        await context.Response.WriteAsync(data + "\n\n");
        await context.Response.Body.FlushAsync();
    }
});

app.Run();

bool HasKey(HttpContext context) =>
    context.Request.Headers.Authorization.ToString() == $"Bearer {providerKey}";

static IResult Unauthorized(HttpContext context)
{
    context.Response.StatusCode = StatusCodes.Status401Unauthorized;
    return Results.Json(new
    {
        error = new { message = "Incorrect API key provided", type = "invalid_request_error" }
    });
}

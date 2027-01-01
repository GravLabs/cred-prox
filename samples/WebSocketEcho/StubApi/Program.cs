using System.Net.WebSockets;
// The offline vendor for the WebSocketEcho example: a WebSocket echo endpoint
// that records the Authorization header of the upgrade request and the frame
// count, so the smoke cells can prove the credential rode the upgrade and the
// frames flowed both ways. Nothing secret is committed or printed.
var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
app.UseWebSockets();
app.MapGet("/__calls", () => Results.Text(Counter.Calls.ToString()));
app.MapGet("/__auth", () => Results.Text(Counter.LastAuth));
app.Map("/ws", async context =>
{
    Counter.Calls++;
    Counter.LastAuth = context.Request.Headers.Authorization.ToString();
    if (!context.WebSockets.IsWebSocketRequest)
    {
        context.Response.StatusCode = StatusCodes.Status400BadRequest;
        return;
    }

    using var socket = await context.WebSockets.AcceptWebSocketAsync();
    var buffer = new byte[1024];
    while (socket.State == WebSocketState.Open)
    {
        var result = await socket.ReceiveAsync(buffer, context.RequestAborted);
        if (result.MessageType == WebSocketMessageType.Close)
        {
            await socket.CloseAsync(WebSocketCloseStatus.NormalClosure, string.Empty, context.RequestAborted);
            break;
        }

        await socket.SendAsync(buffer.AsMemory(0, result.Count), result.MessageType, result.EndOfMessage, context.RequestAborted);
    }
});
app.Run();
return 0;

internal static class Counter
{
    internal static int Calls;
    internal static string LastAuth = "";
}
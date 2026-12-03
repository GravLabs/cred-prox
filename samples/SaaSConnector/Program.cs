using CredProx;

// The CredProx host of the SaaSConnector example: ONE caller (the SaaS backend) acting for
// MANY customers, the customer named per request by the X-Customer header. The per-customer
// instance URL, the per-customer OAuth client and the allow-lists are all appsettings.json;
// the vendor behind it is VendorStub/, one tenant per customer.
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddCredProx(builder.Configuration)
    .AddIdentity();
builder.Services.AddRouting();
builder.Services.AddReverseProxy()
    .LoadFromConfig(builder.Configuration.GetSection("ReverseProxy"))
    .AddCredProx();

var app = builder.Build();
app.MapReverseProxy();
app.Run();

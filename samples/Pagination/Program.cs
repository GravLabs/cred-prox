using CredProx;
using CredProx.Abstractions;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

// An example extension: pagination as an IPipelineFeature, plus one IRequestFeature and
// one IResponseFeature. None of this is built into CredProx; the three contracts are
// [Experimental]. StubApi/ is the offline vendor: three pages of JSON joined by
// Link: rel="next" headers, behind a client-credentials token endpoint.
var builder = WebApplication.CreateBuilder(args);

// AddIdentity brings the OAuthClientCredentials type the vendor route uses.
builder.Services.AddCredProx(builder.Configuration)
    .AddIdentity();

// The pagination handler reads the route's opt-in from the current request.
builder.Services.AddHttpContextAccessor();
builder.Services.AddOptions<PaginationOptions>()
    .Bind(builder.Configuration.GetSection(PaginationOptions.SectionName))
    .ValidateOnStart();
builder.Services.AddSingleton<IValidateOptions<PaginationOptions>, PaginationOptionsValidator>();

// A feature is a plain service registration; the core runs each kind in stage order.
builder.Services.TryAddEnumerable(ServiceDescriptor.Singleton<IPipelineFeature, PaginationFeature>());
builder.Services.TryAddEnumerable(ServiceDescriptor.Singleton<IRequestFeature, ApiVersionHeaderFeature>());
builder.Services.TryAddEnumerable(ServiceDescriptor.Singleton<IResponseFeature, RenameFieldFeature>());

builder.Services.AddRouting();
builder.Services.AddReverseProxy()
    .LoadFromConfig(builder.Configuration.GetSection("ReverseProxy"))
    .AddCredProx();

var app = builder.Build();
app.MapReverseProxy();
app.Run();
return 0;

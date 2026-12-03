using System.Text.Json;
using Azure.Core;
using Azure.Identity;
using CredProx;

// The CredProx host of the WorkloadIdentityFederation example: CredProx runs where
// Azure managed identity does not exist — a GitHub Actions runner, an AKS pod — and
// still holds no secret. The platform's own identity token is exchanged for an Entra
// access token through a federated credential; the host supplies that Azure.Identity
// credential once and CredProx's TokenCredential type acquires and attaches it.
var builder = WebApplication.CreateBuilder(args);

// The documented platform switch. One credential instance for the whole host is the
// seam (ADR-0007: .AddAzure(credential)); Wif__Platform picks its shape. Every
// platform fact comes from the environment the runner already provides — the OIDC
// service and the AKS injector hand Azure.Identity what it needs — so no secret
// ever enters this host's configuration or its command line.
var platform = builder.Configuration["Wif:Platform"];
var tenantId = builder.Configuration["Wif:TenantId"];
var clientId = builder.Configuration["Wif:ClientId"];

// Wif:Authority redirects Entra's AUTHORITY HOST (Azure.Identity composes the
// tenant on top of it). Real runs leave it unset; the offline stand-ins point it
// at the local stand-in, so the exchange runs the real Azure.Identity code path
// against a stand-in tenant.
var authority = builder.Configuration["Wif:Authority"];

TokenCredential? credential = platform switch
{
    // GitHub Actions: ClientAssertionCredential calls back for the runner's OIDC
    // token on every exchange (FetchGitHubOidcTokenAsync below); the audience
    // api://AzureADTokenExchange is the one Entra's Azure-federation docs name.
    // https://learn.microsoft.com/entra/workload-id/workload-identity-federation
    "github-actions" when !string.IsNullOrEmpty(tenantId) && !string.IsNullOrEmpty(clientId) =>
        new ClientAssertionCredential(tenantId, clientId,
            FetchGitHubOidcTokenAsync, NewClientOptions(authority)),

    // AKS: WorkloadIdentityCredential reads the projected token the AKS workload
    // identity injector mounts at AZURE_FEDERATED_TOKEN_FILE, with AZURE_TENANT_ID
    // and AZURE_CLIENT_ID naming the federated identity. Real AKS leaves Wif:Authority
    // unset and the cloud is chosen by the injector's AZURE_AUTHORITY_HOST; the
    // stand-ins point AuthorityHost at the local tenant through the same seam the
    // GitHub arm uses.
    // https://learn.microsoft.com/dotnet/api/azure.identity.workloadidentitycredential
    "aks" => new WorkloadIdentityCredential(NewWorkloadIdentityOptions(authority)),

    _ => null,
};
if (credential is null)
{
    Console.Error.WriteLine(
        "error: set Wif__Platform to github-actions (needs Wif__TenantId and Wif__ClientId)" +
        " or aks (needs AZURE_FEDERATED_TOKEN_FILE, AZURE_TENANT_ID and AZURE_CLIENT_ID" +
        " from the injector) — see README.md.");
    return 1;
}

builder.Services.AddCredProx(builder.Configuration)
    .AddAzure(credential);

builder.Services.AddRouting();
builder.Services.AddReverseProxy()
    .LoadFromConfig(builder.Configuration.GetSection("ReverseProxy"))
    .AddCredProx();

var app = builder.Build();
app.MapReverseProxy();
app.Run();
return 0;

static ClientAssertionCredentialOptions NewClientOptions(string? authority)
{
    // Instance discovery is a network hop to the cloud's instance metadata; offline
    // stand-ins have none, and even a real run gains nothing from it.
    var options = new ClientAssertionCredentialOptions { DisableInstanceDiscovery = true };
    if (!string.IsNullOrEmpty(authority))
    {
        // AuthorityHost is the cloud authority (like the sovereign-cloud seam);
        // the credential requests {AuthorityHost}/{tenant}/oauth2/v2.0/token,
        // which is exactly the stand-in's route shape.
        options.AuthorityHost = new Uri(authority, UriKind.Absolute);
    }

    return options;
}

static WorkloadIdentityCredentialOptions NewWorkloadIdentityOptions(string? authority)
{
    // The AKS arm's offline seam is the same AuthorityHost the GitHub arm uses;
    // instance discovery is a cloud network hop a stand-in tenant cannot answer.
    var options = new WorkloadIdentityCredentialOptions { DisableInstanceDiscovery = true };
    if (!string.IsNullOrEmpty(authority))
    {
        options.AuthorityHost = new Uri(authority, UriKind.Absolute);
    }

    return options;
}

// The runner's OIDC service, exactly as the Actions docs show it: a bearer-
// authenticated GET with the audience Entra expects; the platform token rides the
// "value" field. https://docs.github.com/actions/security-for-github-actions/security-hardening-your-deployments/configuring-openid-connect-in-azure
static async Task<string> FetchGitHubOidcTokenAsync(CancellationToken cancellationToken)
{
    var requestUrl = Environment.GetEnvironmentVariable("ACTIONS_ID_TOKEN_REQUEST_URL")
        ?? throw new InvalidOperationException(
            "ACTIONS_ID_TOKEN_REQUEST_URL is not set (not running on a GitHub Actions runner?)");
    var requestToken = Environment.GetEnvironmentVariable("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
        ?? throw new InvalidOperationException(
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN is not set (the job needs permissions.id-token: write)");
    using var client = new HttpClient();
    client.DefaultRequestHeaders.Authorization =
        new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", requestToken);
    var url = $"{requestUrl}?audience={Uri.EscapeDataString("api://AzureADTokenExchange")}";
    using var response = await client.GetAsync(url, cancellationToken);
    response.EnsureSuccessStatusCode();
    using var payload = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
    return payload.RootElement.GetProperty("value").GetString()
        ?? throw new InvalidOperationException("the OIDC response carried no token value");
}

using Azure;
using Azure.Core;
using CredProx;
using CredProx.Abstractions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// The add-on <c>TokenCredential</c> type: the scope reaches the Azure credential, the
/// token is cached until its expiry, and pipeline failures surface as
/// <see cref="InvalidOperationException"/> naming only the exception type.
/// </summary>
public sealed class AzureTokenCredentialProviderTests
{
    private static CredentialRequestContext Context(string partition = "p1") =>
        new() { CredentialName = "arm", Partition = partition };

    [Fact]
    public async Task Scope_ReachesTheTokenCredential()
    {
        var credential = new FakeTokenCredential("azure-token", TimeSpan.FromHours(1));
        var provider = CreateProvider(credential);

        var token = await provider.GetCredentialAsync(
            new TokenCredentialOptions { Scope = "https://management.azure.com/.default" },
            TestSecrets.AccessorFor(new()), Context(), default);

        Assert.Equal("azure-token", token);
        Assert.Equal(["https://management.azure.com/.default"], Assert.Single(credential.RequestedScopes));
    }

    // A reload binds a new options instance; a changed Scope must mint a new token rather
    // than serve the one cached for the old scope.
    [Fact]
    public async Task ScopeChangedByReload_MissesTheCache()
    {
        var credential = new FakeTokenCredential("azure-token", TimeSpan.FromHours(1));
        var provider = CreateProvider(credential);

        await provider.GetCredentialAsync(
            new TokenCredentialOptions { Scope = "https://old.example/.default" },
            TestSecrets.AccessorFor(new()), Context(), default);
        await provider.GetCredentialAsync(
            new TokenCredentialOptions { Scope = "https://new.example/.default" },
            TestSecrets.AccessorFor(new()), Context(), default);

        Assert.Equal(2, credential.CallCount);
        Assert.Equal(["https://new.example/.default"], credential.RequestedScopes[1]);
    }

    [Fact]
    public async Task Token_IsCachedUntilExpiry()
    {
        var time = new FakeTimeProvider();
        var credential = new FakeTokenCredential("azure-token", TimeSpan.FromMinutes(30), time);
        var provider = CreateProvider(credential, time);
        var options = new TokenCredentialOptions { Scope = "scope" };

        await provider.GetCredentialAsync(options, TestSecrets.AccessorFor(new()), Context(), default);

        // Served while now < min(started + 0.8×30min, started + 30min − 30s) = started + 24min.
        time.Advance(TimeSpan.FromMinutes(20));
        await provider.GetCredentialAsync(options, TestSecrets.AccessorFor(new()), Context(), default);
        Assert.Equal(1, credential.CallCount);

        time.Advance(TimeSpan.FromMinutes(5));
        await provider.GetCredentialAsync(options, TestSecrets.AccessorFor(new()), Context(), default);
        Assert.Equal(2, credential.CallCount);
    }

    [Fact]
    public async Task CredentialFailure_WrapsWithExceptionTypeNameOnly()
    {
        var credential = new FakeTokenCredential(new RequestFailedException(401, "hidden detail with secret s3cret"));
        var provider = CreateProvider(credential);

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            provider.GetCredentialAsync(
                new TokenCredentialOptions { Scope = "scope" },
                TestSecrets.AccessorFor(new()), Context(), default).AsTask());

        Assert.Contains("arm", error.Message);
        Assert.Contains(nameof(RequestFailedException), error.Message);
        Assert.DoesNotContain("s3cret", error.Message);
    }

    [Fact]
    public async Task Cancellation_Propagates()
    {
        var credential = new FakeTokenCredential(new OperationCanceledException());
        var provider = CreateProvider(credential);
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            provider.GetCredentialAsync(
                new TokenCredentialOptions { Scope = "scope" },
                TestSecrets.AccessorFor(new()), Context(), cts.Token).AsTask());
    }

    [Fact]
    public void Attachment_IsBearerAuthorizationHeader()
    {
        var options = new TokenCredentialOptions { Scope = "scope" };
        var attachment = (IHasAttachment)options;

        Assert.Equal(CredentialLocation.Header, attachment.Location);
        Assert.Equal("Authorization", attachment.Name);
        Assert.Equal("Bearer ", attachment.Prefix);
    }

    // mutation survivors: the argument guards on the provider and the add-on, and
    // the registered type name, were untested at their own level.

    [Fact]
    public void Type_IsTheRegisteredCredentialTypeName()
    {
        var provider = CreateProvider(new FakeTokenCredential("t", TimeSpan.FromHours(1)));

        Assert.Equal("TokenCredential", provider.Type);
    }

    [Fact]
    public async Task NullOptions_Throws()
    {
        var provider = CreateProvider(new FakeTokenCredential("t", TimeSpan.FromHours(1)));

        await Assert.ThrowsAsync<ArgumentNullException>(() =>
            provider.GetCredentialAsync(
                null!, TestSecrets.AccessorFor(new()), Context(), default).AsTask());
    }

    [Fact]
    public async Task NullContext_Throws()
    {
        var provider = CreateProvider(new FakeTokenCredential("t", TimeSpan.FromHours(1)));

        await Assert.ThrowsAsync<ArgumentNullException>(() =>
            provider.GetCredentialAsync(
                new TokenCredentialOptions { Scope = "scope" },
                TestSecrets.AccessorFor(new()), null!, default).AsTask());
    }

    [Fact]
    public void AddCredProxAzureTokenCredential_NullServices_Throws()
    {
        Assert.Throws<ArgumentNullException>(() =>
            AzureKeyVaultServiceCollectionExtensions.AddCredProxAzureTokenCredential(
                null!, new FakeTokenCredential("t", TimeSpan.FromHours(1))));
    }

    [Fact]
    public void AddCredProxAzureTokenCredential_NullCredential_Throws()
    {
        Assert.Throws<ArgumentNullException>(() =>
            new ServiceCollection().AddCredProxAzureTokenCredential(null!));
    }

    [Fact]
    public async Task AddCredProxAzureTokenCredential_BindsThroughTheBinder()
    {
        var time = new FakeTimeProvider();
        var credential = new FakeTokenCredential("arm-token", TimeSpan.FromHours(1), time);
        var configuration = new Microsoft.Extensions.Configuration.ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["CredProx:Credentials:arm:Type"] = "TokenCredential",
                ["CredProx:Credentials:arm:Scope"] = "https://management.azure.com/.default",
            })
            .Build();

        var services = new Microsoft.Extensions.DependencyInjection.ServiceCollection();
        services.AddCredProxTokenCache();
        services.AddCredProxConfigurationSecrets(configuration);
        services.AddCredProxAzureTokenCredential(credential);
        services.AddCredProxCredentials(configuration);

        var registry = services.BuildServiceProvider().GetRequiredService<CredentialRegistry>();

        var binding = registry.Get("arm");
        Assert.Equal("TokenCredential", binding.TypeName);
        Assert.Equal("arm-token", await binding.GetCredential(
            new CredentialRequestContext { CredentialName = "arm" }, default));

        var request = new HttpRequestMessage(HttpMethod.Get, "https://management.azure.com/subscriptions");
        binding.Attach!(request, "arm-token");
        Assert.Equal("Bearer arm-token", request.Headers.Authorization!.ToString());
    }

    [Fact]
    public async Task ExpiresOnMoreThanADayOut_IsCappedAt24Hours_WithOneWarning()
    {
        // ExpiresOn is absolute, so the cap bounds it at now + 24 h on the injected clock,
        // like every other token provider's lifetime. Built through DI so the provider picks
        // up the host's TimeProvider and logger.
        var time = new FakeTimeProvider();
        var credential = new FakeTokenCredential("arm-token", TimeSpan.FromHours(48), time);
        var logger = new CollectingLogger();
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["CredProx:Credentials:arm:Type"] = "TokenCredential",
                ["CredProx:Credentials:arm:Scope"] = "scope",
            })
            .Build();
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(time);
        services.AddSingleton<ILogger<AzureTokenCredentialProvider>>(logger);
        services.AddCredProxTokenCache();
        services.AddCredProxConfigurationSecrets(configuration);
        services.AddCredProxAzureTokenCredential(credential);
        services.AddCredProxCredentials(configuration);
        var binding = services.BuildServiceProvider().GetRequiredService<CredentialRegistry>().Get("arm");
        var context = new CredentialRequestContext { CredentialName = "arm" };

        Assert.Equal("arm-token", await binding.GetCredential(context, default));
        time.Advance(TimeSpan.FromHours(20));               // past 80 % of 24 h, below 80 % of 48 h
        Assert.Equal("arm-token", await binding.GetCredential(context, default));
        Assert.Equal(2, credential.CallCount);

        var notice = Assert.Single(logger.Messages, static m => m.Contains("more than 24 hours"));
        Assert.Contains("arm", notice, StringComparison.Ordinal);
        Assert.DoesNotContain("arm-token", notice, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ExpiresOnWithinADay_IsNotCapped()
    {
        var time = new FakeTimeProvider();
        var credential = new FakeTokenCredential("azure-token", TimeSpan.FromHours(10), time);
        var provider = CreateProvider(credential, time);
        var options = new TokenCredentialOptions { Scope = "scope" };

        await provider.GetCredentialAsync(options, TestSecrets.AccessorFor(new()), Context(), default);
        time.Advance(TimeSpan.FromHours(7));                // below 80 % of 10 h
        await provider.GetCredentialAsync(options, TestSecrets.AccessorFor(new()), Context(), default);

        Assert.Equal(1, credential.CallCount);
    }

    [Fact]
    public void MissingScope_FailsStartup()
    {
        var configuration = new Microsoft.Extensions.Configuration.ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["CredProx:Credentials:arm:Type"] = "TokenCredential",
            })
            .Build();

        var services = new Microsoft.Extensions.DependencyInjection.ServiceCollection();
        services.AddCredProxTokenCache();
        services.AddCredProxConfigurationSecrets(configuration);
        services.AddCredProxAzureTokenCredential(new FakeTokenCredential("t", TimeSpan.FromHours(1)));
        services.AddCredProxCredentials(configuration);

        var error = Assert.Throws<Microsoft.Extensions.Options.OptionsValidationException>(() =>
            services.BuildServiceProvider().GetRequiredService<CredentialRegistry>());
        Assert.Contains("Scope", error.Message);
    }

    [Fact]
    public void EmptyTokenTypeName_AttachesRawToken()
    {
        var options = new TokenCredentialOptions { Scope = "scope", TokenTypeName = "" };

        Assert.Equal("", ((IHasAttachment)options).Prefix);
    }

    [Fact]
    public void Constructor_RejectsNullArguments()
    {
        var cache = new InMemoryTokenCache(Options.Create(new TokenCacheOptions()), new FakeTimeProvider());
        Assert.Throws<ArgumentNullException>(() => new AzureTokenCredentialProvider(null!, new FakeTokenCredential("t", TimeSpan.FromHours(1))));
        Assert.Throws<ArgumentNullException>(() => new AzureTokenCredentialProvider(cache, null!));
        Assert.Throws<ArgumentNullException>(() => new AzureTokenCredentialProvider(
            cache, new FakeTokenCredential("t", TimeSpan.FromHours(1)), null!));
    }

    private static AzureTokenCredentialProvider CreateProvider(
        TokenCredential credential,
        FakeTimeProvider? time = null)
    {
        time ??= new FakeTimeProvider();
        var cache = new InMemoryTokenCache(Options.Create(new TokenCacheOptions()), time);
        return new AzureTokenCredentialProvider(cache, credential, time);
    }

    private sealed class CollectingLogger : ILogger<AzureTokenCredentialProvider>
    {
        public List<string> Messages { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter) => Messages.Add(formatter(state, exception));
    }

    private sealed class FakeTokenCredential : TokenCredential
    {
        private readonly string? _token;
        private readonly TimeSpan? _lifetime;
        private readonly Exception? _failure;
        private readonly TimeProvider _time;

        public FakeTokenCredential(string token, TimeSpan lifetime, TimeProvider? time = null)
        {
            _token = token;
            _lifetime = lifetime;
            _time = time ?? TimeProvider.System;
        }

        public FakeTokenCredential(Exception failure)
        {
            _failure = failure;
            _time = TimeProvider.System;
        }

        public int CallCount { get; private set; }

        public List<string[]> RequestedScopes { get; } = [];

        public override AccessToken GetToken(
            TokenRequestContext requestContext,
            CancellationToken cancellationToken) =>
            GetTokenAsync(requestContext, cancellationToken).GetAwaiter().GetResult();

        public override ValueTask<AccessToken> GetTokenAsync(
            TokenRequestContext requestContext,
            CancellationToken cancellationToken)
        {
            CallCount++;
            RequestedScopes.Add(requestContext.Scopes);
            cancellationToken.ThrowIfCancellationRequested();

            if (_failure is not null)
            {
                return ValueTask.FromException<AccessToken>(_failure);
            }

            return new ValueTask<AccessToken>(
                new AccessToken(_token!, _time.GetUtcNow() + _lifetime!.Value));
        }
    }
}

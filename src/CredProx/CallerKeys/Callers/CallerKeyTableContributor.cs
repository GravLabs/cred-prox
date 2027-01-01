using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using Microsoft.Extensions.Configuration;

namespace CredProx;

/// <summary>
/// Builds the caller-key table eagerly, inside the bind that produced the registry — at
/// host start and on every accepted rebind — so the table is committed as the same
/// accepted unit the registry is (see <see cref="ICallerRegistryContributor"/>). A key
/// whose <c>secret:</c> reference cannot be resolved here refuses the whole bind, exactly
/// like a refused shape: the previous registry and the previous table keep serving
/// together, startup is refused for the initial bind, and one error line names caller and
/// key. The request path never rebuilds and never resolves a secret: lookups read the
/// table committed in the live generation, so derived data can never drift from (or be
/// poisoned by configuration) the registry it was built against.
/// </summary>
/// <remarks>
/// Key entry shape was validated in the same bind (by <see cref="CallerKeyRules"/>) before
/// this runs; a failure here means a <c>secret:</c> reference went unresolvable between
/// validation and the table build, or the entry disappeared under the accepted registry.
/// Exceptions name caller and key id — never a key value or hash.
/// </remarks>
[Experimental("CREDPROX001")]
internal sealed class CallerKeyTableContributor : ICallerRegistryContributor
{
    private const string SecretReferencePrefix = "secret:";
    private readonly SecretAccessorFactory _accessorFactory;

    public CallerKeyTableContributor(SecretAccessorFactory accessorFactory) =>
        _accessorFactory = accessorFactory;

    // The configuration argument is what the validated snapshot replaces: the table is
    // built from the registry's validated sections, never from live configuration, so
    // this parameter only keeps the existing call sites and DI registration working.
    public CallerKeyTableContributor(IConfiguration configuration, SecretAccessorFactory accessorFactory)
        : this(accessorFactory)
    {
    }

    public object Contribute(CallerRegistry registry)
    {
        var entries = new List<CallerKeyEntry>();

        foreach (var callerId in registry.CallerIds)
        {
            // The validated snapshot, not live configuration: a refused or never-accepted
            // rebind must not put its keys into the table.
            if (!registry.ValidatedSections.TryGetValue(callerId, out var callerSection))
            {
                continue;
            }
            var secrets = _accessorFactory.CreateAccessor(callerSection);
            var seenKeyIds = new HashSet<string>(StringComparer.Ordinal);

            foreach (var keySection in callerSection.GetSection("Keys").GetChildren())
            {
                var keyId = keySection["KeyId"]
                    ?? throw new CallerKeyBindException($"Caller '{callerId}' declares a key with no KeyId.");
                if (!seenKeyIds.Add(keyId))
                {
                    throw new CallerKeyBindException($"Caller '{callerId}' declares the key id '{keyId}' twice.");
                }
                foreach (var child in keySection.GetChildren())
                {
                    if (child.Key is not ("KeyId" or "KeyHash" or "ExpiresAt"))
                    {
                        throw new CallerKeyBindException(
                            $"Caller '{callerId}' key '{keyId}' declares the unknown key '{child.Key}'.");
                    }
                }

                var hashDeclaration = keySection["KeyHash"]
                    ?? throw new CallerKeyBindException($"Caller '{callerId}' key '{keyId}' has no KeyHash.");

                var hash = ResolveHash(secrets, hashDeclaration, callerId, keyId);

                DateTimeOffset? expiresAt = null;
                var expiry = keySection["ExpiresAt"];
                if (!string.IsNullOrWhiteSpace(expiry))
                {
                    if (!DateTimeOffset.TryParse(expiry, CultureInfo.InvariantCulture, DateTimeStyles.None, out var parsed))
                    {
                        throw new CallerKeyBindException($"Caller '{callerId}' key '{keyId}' has an unparseable ExpiresAt.");
                    }

                    expiresAt = parsed;
                }

                entries.Add(new CallerKeyEntry(callerId, keyId, hash, expiresAt));
            }
        }

        return new CallerKeyTable(entries);
    }

    // The one place a bind resolves a secret (CallerKeyRules checks the declaration's
    // shape only, so each declared secret is read through the caller's own accessor
    // exactly once per bind), and the resolved value must parse as sha256:<hex>. A
    // failure throws — the provider treats it as a refused bind; nothing about the value
    // or the secret enters the exception: it names caller, key and the source exception's
    // type, never its message.
    private static byte[] ResolveHash(ScopedSecretAccessor secrets, string declaration, string callerId, string keyId)
    {
        var value = declaration;
        if (declaration.StartsWith(SecretReferencePrefix, StringComparison.Ordinal))
        {
            var name = declaration[SecretReferencePrefix.Length..];
            try
            {
                value = secrets.GetSecretAsync(name, CancellationToken.None).AsTask().GetAwaiter().GetResult();
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                throw new CallerKeyBindException(
                    $"Caller '{callerId}' key '{keyId}' could not resolve its KeyHash secret (source exception {ex.GetType().Name}).", ex);
            }

            if (string.IsNullOrWhiteSpace(value))
            {
                throw new CallerKeyBindException($"Caller '{callerId}' key '{keyId}' resolved an empty KeyHash secret.");
            }
        }

        if (!CallerKeyRules.TryParseHash(value!, out var hash))
        {
            throw new CallerKeyBindException(
                $"Caller '{callerId}' key '{keyId}' has a KeyHash that is not 'sha256:<64 hex digits>'.");
        }

        return hash;
    }
}

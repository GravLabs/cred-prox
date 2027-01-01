using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using CredProx.Abstractions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Options;

namespace CredProx;

/// <summary>
/// Binds every <c>CredProx:Callers:&lt;id&gt;</c> section into a <see cref="CallerRegistry"/>
/// a broken operation pattern or budget
/// fails startup with one <see cref="OptionsValidationException"/> naming the caller.
/// Unknown configuration keys under a caller are rejected too: a typo in an
/// allow-list entry must fail closed, never silently widen the caller's access.
/// </summary>
/// <remarks>
/// The core reads the policy shape only. <c>Keys</c> is accepted but not read here — the
/// <c>CredProx.CallerKeys</c> add-on owns its entries (its contributed rules validate them
/// at startup and on every rebind). <c>TokenClientIds</c> likewise belongs to
/// <c>CredProx.CallerTokens</c>. A 0.11.0 configuration binds unchanged.
/// </remarks>
[Experimental("CREDPROX001")]
internal sealed class CallerBinder
{
    // An interval near TimeSpan.MaxValue overflows the window arithmetic; the cap
    // keeps every accepted interval inside the range the limiter can roll.
    private static readonly TimeSpan MaxInterval = TimeSpan.FromDays(366);

    private readonly IConfiguration _configuration;
    private readonly IReadOnlyList<ICallerRegistryValidator> _validators;

    /// <summary>Creates the binder.</summary>
    /// <param name="configuration">The application configuration root.</param>
    /// <param name="accessorFactory">
    /// Unused by the core since caller keys moved to <c>CredProx.CallerKeys</c>; kept for
    /// the 0.11.0 constructor shape. Feature packages that read secret references build
    /// their own accessors from the same factory.
    /// </param>
    /// <param name="validators">
    /// Rules contributed by feature packages (see <see cref="ICallerRegistryValidator"/>).
    /// Every one runs over the complete registry view on every bind and rebind — a refused
    /// registry never takes effect.
    /// </param>
    public CallerBinder(
        IConfiguration configuration,
        SecretAccessorFactory accessorFactory,
        IEnumerable<ICallerRegistryValidator> validators)
    {
        _configuration = configuration ?? throw new ArgumentNullException(nameof(configuration));
        ArgumentNullException.ThrowIfNull(accessorFactory);
        _validators = [.. validators ?? throw new ArgumentNullException(nameof(validators))];
    }

    /// <summary>
    /// Binds every configured caller. At least one caller must be configured: registering
    /// caller authentication with no callers would authenticate nobody.
    /// </summary>
    /// <exception cref="OptionsValidationException">
    /// No caller is configured, or one fails validation.
    /// </exception>
    /// <summary>
    /// When the caller machinery was registered implicitly by the core entry rather than
    /// by name, an empty caller set at startup is a valid fail-closed state: the stage
    /// exists and refuses until a reload adds callers. An explicit registration with no
    /// callers could never admit anything, so that stays a startup refusal.
    /// </summary>
    internal bool AllowEmptyAtStartup { get; init; }

    public CallerRegistry Bind()
    {
        var (registry, errors) = BindCore();

        if (registry is not null && registry.Count == 0 && !AllowEmptyAtStartup)
        {
            errors.Add("Caller authentication is registered but no caller is configured under 'CredProx:Callers'.");
        }

        if (errors.Count > 0)
        {
            throw new OptionsValidationException("CredProx", typeof(object), errors);
        }

        return registry!;
    }

    /// <summary>
    /// Rebinds after a configuration change: callers are rebuilt from the current
    /// configuration (removing a caller's last key revokes it; removing every caller is a
    /// deliberate kill switch and is allowed here, unlike at startup). A failed rebind
    /// keeps the previous registry serving.
    /// </summary>
    /// <exception cref="OptionsValidationException">A caller fails to bind.</exception>
    public CallerRegistry Rebind()
    {
        var (registry, errors) = BindCore();

        if (errors.Count > 0)
        {
            throw new OptionsValidationException("CredProx", typeof(object), errors);
        }

        return registry!;
    }

    private (CallerRegistry? Registry, List<string> Errors) BindCore()
    {
        var errors = new List<string>();
        var callers = new Dictionary<string, CallerDefinition>(StringComparer.OrdinalIgnoreCase);
        var tokenClientIds = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase);
        var entries = new List<CallerRegistryEntry>();
        var sections = new Dictionary<string, IConfigurationSection>(StringComparer.Ordinal);

        foreach (var section in _configuration.GetSection("CredProx:Callers").GetChildren())
        {
            entries.Add(new CallerRegistryEntry(section.Key, section));
            sections[section.Key] = Snapshot(section);
            if (TryBindOne(section, errors, out var definition))
            {
                callers[section.Key] = definition;
                // Freeze the accepted token client id listing with this generation:
                // the token mapper follows the generation that serves, so an edit
                // the validators refused cannot retarget which caller owns an id.
                var listedClients = new List<string>();
                foreach (var client in section.GetSection("TokenClientIds").GetChildren())
                {
                    if (!string.IsNullOrEmpty(client.Value))
                    {
                        listedClients.Add(client.Value);
                    }
                }
                tokenClientIds[section.Key] = listedClients;
            }
        }

        // The contributed rules see the complete configured set in configuration order —
        // cross-caller rules (one client id claimed by two callers) are why every entry
        // arrives in a single call — and they see it on every rebind too: a live edit
        // into a refused shape fails here, before any swap, so the provider keeps the
        // previous registry serving.
        foreach (var validator in _validators)
        {
            errors.AddRange(validator.Validate(entries));
        }

        var registry = errors.Count == 0 ? new CallerRegistry(callers, tokenClientIds) : null;
        registry?.SetValidatedSections(sections);
        return (registry, errors);
    }

    private bool TryBindOne(IConfigurationSection section, List<string> errors, out CallerDefinition definition)
    {
        var callerId = section.Key;
        RejectUnknownKeys(section, callerId, errors);

        // Keys is accepted-but-unread, and TokenClientIds is frozen into the accepted
        // generation by the bind loop but not checked here: each feature package
        // validates its own entries through ICallerRegistryValidator, on this bind and
        // on every rebind. The core binds the policy only.
        var operations = new List<CallerOperationRule>();
        foreach (var ruleSection in section.GetSection("Operations").GetChildren())
        {
            if (TryBindOperation(callerId, ruleSection, errors, out var rule))
            {
                operations.Add(rule);
            }
        }

        CallerLimits? limits = null;
        var limitsSection = section.GetSection("Limits");
        if (limitsSection.Exists())
        {
            limits = TryBindLimits(callerId, limitsSection, errors);
        }

        // the optional query-parameter key name. Present-but-broken is a startup
        // refusal, never a silent fall back to the header path: a name that could not
        // survive the wire would leave the caller believing a key shape works while it
        // only ever answers 401.
        string? queryParameterName = null;
        var queryParameterSection = section.GetSection("QueryParameterName");
        if (queryParameterSection.Exists())
        {
            var declared = queryParameterSection.Value;
            if (string.IsNullOrWhiteSpace(declared))
            {
                errors.Add($"The caller '{callerId}' declares 'QueryParameterName' with an empty value. "
                    + "The option is honoured only with the exact parameter name; remove the key to keep "
                    + "the header path.");
            }
            else if (!string.Equals(declared, declared.Trim(), StringComparison.Ordinal))
            {
                errors.Add($"The caller '{callerId}' declares 'QueryParameterName' with leading or "
                    + "trailing whitespace — query parameter names are matched verbatim, so a padded "
                    + "name admits nobody.");
            }
            else if (!IsUrlUnreservedName(declared))
            {
                errors.Add($"The caller '{callerId}' declares 'QueryParameterName' as '{declared}'. "
                    + "The name must consist only of URL-unreserved characters (A-Z, a-z, 0-9, "
                    + "'-', '.', '_', '~'): a name that needs encoding on the wire can be read "
                    + "as two different segments by the two readers of the query, so one arm "
                    + "would authenticate while the other misses the strip.");
            }
            else
            {
                queryParameterName = declared;
            }
        }

        definition = null!;
        if (errors.Count > 0)
        {
            return false;
        }

        definition = new CallerDefinition(callerId, operations, limits, queryParameterName);
        return true;
    }

    // a name outside the URL-unreserved set needs percent-encoding to travel, and
    // the handler (which reads the parsed query) and the strip feature (which decodes the
    // raw segment) can then read the same segment as two different names — the key
    // authenticates on one read and reaches the vendor because of the other. Refuse such
    // names at startup: an unreserved name encodes to itself, so no wire spelling can
    // split the two reads. (The strip decodes the same way the parser does as the belt.)
    private static bool IsUrlUnreservedName(string value)
    {
        foreach (var character in value)
        {
            if (!char.IsAsciiLetterOrDigit(character)
                && character is not ('-' or '.' or '_' or '~'))
            {
                return false;
            }
        }

        return true;
    }

    // Budget values are plain config here (no secret: references); a malformed number or
    // window fails the bind like any other config error. Returns null on error so
    // the caller-level error list decides; an empty-but-present Limits section binds to
    // an unlimited CallerLimits (PermitsPerInterval 0) — legal, just pointless.
    private static CallerLimits? TryBindLimits(string callerId, IConfigurationSection limitsSection, List<string> errors)
    {
        if (!TryReadNonNegativeInt(limitsSection, "PermitsPerInterval", "Limits:", callerId, errors, out var permits)
            || !TryReadPositiveInterval(limitsSection, "Interval", "Limits:", callerId, errors, out var interval)
            // The held inbound window bound; null keeps the default, 0 disables.
            || !TryReadNonNegativeInt(limitsSection, "MaxHeldInbound", "Limits:", callerId, errors, out var maxHeld))
        {
            return null;
        }

        var limits = new CallerLimits { MaxHeldInbound = maxHeld };
        if (permits is { } parsedPermits)
        {
            limits.PermitsPerInterval = parsedPermits;
        }

        if (interval is { } parsedInterval)
        {
            limits.Interval = parsedInterval;
        }

        foreach (var clusterSection in limitsSection.GetSection("Clusters").GetChildren())
        {
            var clusterPath = $"Limits:Clusters:{clusterSection.Key}:";
            if (!TryReadNonNegativeInt(clusterSection, "PermitsPerInterval", clusterPath, callerId, errors, out var clusterPermits)
                || !TryReadPositiveInterval(clusterSection, "Interval", clusterPath, callerId, errors, out var clusterInterval))
            {
                return null;
            }

            limits.Clusters[clusterSection.Key] = new CallerClusterLimits
            {
                PermitsPerInterval = clusterPermits,
                Interval = clusterInterval,
            };
        }

        return limits;
    }

    // An absent or blank value reads as null. A present value that does not parse records
    // the error and returns false, so the caller stops at the first bad limit.
    private static bool TryReadNonNegativeInt(
        IConfigurationSection section, string key, string pathPrefix, string callerId, List<string> errors, out int? value)
    {
        value = null;
        var raw = section[key];
        if (string.IsNullOrWhiteSpace(raw))
        {
            return true;
        }

        if (!int.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out var parsed) || parsed < 0)
        {
            errors.Add($"The caller '{callerId}' declares {pathPrefix}{key} '{raw}', which must be a non-negative integer.");
            return false;
        }

        value = parsed;
        return true;
    }

    private static bool TryReadPositiveInterval(
        IConfigurationSection section, string key, string pathPrefix, string callerId, List<string> errors, out TimeSpan? value)
    {
        value = null;
        var raw = section[key];
        if (string.IsNullOrWhiteSpace(raw))
        {
            return true;
        }

        if (TimeSpanValues.IsBareNumber(raw))
        {
            errors.Add($"The caller '{callerId}' declares {pathPrefix}{key} '{raw}', {TimeSpanValues.AmbiguousAdvice}");
            return false;
        }

        if (!TryParseInterval(raw, out var parsed) || parsed <= TimeSpan.Zero)
        {
            errors.Add($"The caller '{callerId}' declares {pathPrefix}{key} '{raw}', which must be a positive TimeSpan.");
            return false;
        }

        if (parsed > MaxInterval)
        {
            errors.Add($"The caller '{callerId}' declares {pathPrefix}{key} '{raw}', which must not exceed 366 days.");
            return false;
        }

        value = parsed;
        return true;
    }

    private static bool TryParseInterval(string value, out TimeSpan interval) =>
        TimeSpan.TryParse(value, CultureInfo.InvariantCulture, out interval);

    // The validated snapshot is a copy, not a live view: a reload mutates the same
    // section objects in place, so a section held from an earlier generation would
    // otherwise show the later configuration.
    private static IConfigurationSection Snapshot(IConfigurationSection section)
    {
        var data = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        void Walk(IConfigurationSection current, string prefix)
        {
            foreach (var child in current.GetChildren())
            {
                var path = prefix.Length == 0 ? child.Key : prefix + ":" + child.Key;
                if (child.Value is not null)
                {
                    data[path] = child.Value;
                }
                Walk(child, path);
            }
        }
        Walk(section, "caller");
        return new ConfigurationBuilder()
            .AddInMemoryCollection(data)
            .Build()
            .GetSection("caller");
    }

    private static bool TryBindOperation(
        string callerId, IConfigurationSection ruleSection, List<string> errors, out CallerOperationRule rule)
    {
        rule = null!;
        var route = ruleSection["Route"];
        if (route is not null && string.IsNullOrWhiteSpace(route))
        {
            errors.Add($"The caller '{callerId}' declares an operation with an empty Route.");
            return false;
        }

        var methods = ruleSection.GetSection("Methods").GetChildren().Select(m => m.Value).ToList();
        if (methods.Any(string.IsNullOrWhiteSpace))
        {
            errors.Add($"The caller '{callerId}' declares an operation with an empty Methods entry.");
            return false;
        }

        var patterns = ruleSection.GetSection("Paths").GetChildren().Select(p => p.Value).ToList();
        foreach (var pattern in patterns)
        {
            if (pattern is null || !PathPatterns.IsValidPattern(pattern))
            {
                errors.Add(
                    $"The caller '{callerId}' declares the path pattern '{pattern}', which must start with '/' and use '*' (one segment) or a trailing '**' as wildcards.");
                return false;
            }
        }

        // an optional scope name, e.g. an Entra app-role value. An empty
        // name would match no role — the same typo-shaped fail-closed family as Route.
        var name = ruleSection["Name"];
        if (name is not null && string.IsNullOrWhiteSpace(name))
        {
            errors.Add($"The caller '{callerId}' declares an operation with an empty Name.");
            return false;
        }

        // scope matching is ordinal, so a padded name — config-clean at a
        // glance — can never intersect a real role and locks the rule out for everyone.
        // Refused like a padded TokenClientIds entry, never silently trimmed.
        if (name is not null && !string.Equals(name, name.Trim(), StringComparison.Ordinal))
        {
            errors.Add(
                $"The caller '{callerId}' declares '{ruleSection.Path}' with a Name that has leading or "
                + "trailing whitespace — scope names are matched verbatim, so a padded name admits nobody.");
            return false;
        }

        rule = new CallerOperationRule(
            route,
            methods.Where(m => m is not null).Select(m => m!).ToList(),
            patterns.Where(p => p is not null).Select(p => p!).ToList(),
            name);
        return true;
    }

    // The exact key shape this binder reads. Anything else under a caller is a typo —
    // and a typo in an allow-list entry (e.g. "PathPatterns" for "Paths") would otherwise
    // be silently ignored and admit the caller to EVERYTHING. A security allow-list fails
    // closed on a config error, at startup and on reload alike.
    // Keys and TokenClientIds are accepted but not read here: CredProx.CallerKeys and
    // CredProx.CallerTokens own those sections' values (their contributed rules validate
    // entries at startup and on every rebind); the core keeps both names so a 0.11.0
    // config still binds.
    private static readonly HashSet<string> CallerLevelKeys =
        new(StringComparer.OrdinalIgnoreCase)
        {
            "Keys", "Operations", "Limits", "TokenClientIds", "QueryParameterName",
        };

    private static readonly HashSet<string> OperationEntryKeys =
        new(StringComparer.OrdinalIgnoreCase) { "Route", "Methods", "Paths", "Name" };

    // a typo under Limits (e.g. "Permits" for "PermitsPerInterval") must fail
    // closed too — silently ignoring it would run the caller UNLIMITED, the exact
    // fail-open the rule exists to prevent.
    private static readonly HashSet<string> LimitsKeys =
        new(StringComparer.OrdinalIgnoreCase) { "PermitsPerInterval", "Interval", "Clusters", "MaxHeldInbound" };

    private static readonly HashSet<string> ClusterLimitsEntryKeys =
        new(StringComparer.OrdinalIgnoreCase) { "PermitsPerInterval", "Interval" };

    private static void RejectUnknownKeys(IConfigurationSection callerSection, string callerId, List<string> errors)
    {
        foreach (var child in callerSection.GetChildren())
        {
            if (!CallerLevelKeys.Contains(child.Key))
            {
                AddUnknownKeyError(errors, callerId, child.Key, CallerLevelKeys);
            }
        }

        RejectUnknownEntryKeys(callerSection.GetSection("Operations"), "Operations", OperationEntryKeys, callerId, errors);

        var limitsSection = callerSection.GetSection("Limits");
        foreach (var child in limitsSection.GetChildren())
        {
            if (!LimitsKeys.Contains(child.Key))
            {
                AddUnknownKeyError(errors, callerId, $"Limits:{child.Key}", LimitsKeys);
            }
        }

        RejectUnknownEntryKeys(
            limitsSection.GetSection("Clusters"), "Limits:Clusters", ClusterLimitsEntryKeys, callerId, errors);

        RejectScalars(callerSection, callerId, errors);
    }

    // A single value where a list or block belongs has no children, so every reader in
    // this binder sees an empty list there, and an empty allow-list, method list, path
    // list or limit means "no restriction". "Paths": "/v1/reports/*" would admit every
    // path. Refuse it, at startup and on every rebind. A blank value reads as absent,
    // as it does for every other key here.
    private static void RejectScalars(IConfigurationSection callerSection, string callerId, List<string> errors)
    {
        var operations = callerSection.GetSection("Operations");
        RejectScalar(operations, "Operations", callerId, errors);
        RejectBlocks(callerSection, callerId, errors);
        foreach (var entry in operations.GetChildren())
        {
            var entryPath = $"Operations:{entry.Key}";
            RejectScalar(entry, entryPath, callerId, errors);
            RejectBlocks(entry, callerId, errors);
            RejectScalar(entry.GetSection("Methods"), $"{entryPath}:Methods", callerId, errors);
            RejectScalar(entry.GetSection("Paths"), $"{entryPath}:Paths", callerId, errors);
        }

        var limits = callerSection.GetSection("Limits");
        RejectScalar(limits, "Limits", callerId, errors);
        var clusters = limits.GetSection("Clusters");
        RejectScalar(clusters, "Limits:Clusters", callerId, errors);
        foreach (var cluster in clusters.GetChildren())
        {
            RejectScalar(cluster, $"Limits:Clusters:{cluster.Key}", callerId, errors);
            RejectBlocks(cluster, callerId, errors);
        }
    }

    // The reverse of RejectScalars: a block where a scalar belongs binds as ABSENT, and
    // an absent Route or limit means "no restriction" — the silent widening. Refuse it,
    // at startup and on every rebind.
    private static void RejectBlocks(IConfigurationSection section, string callerId, List<string> errors)
    {
        foreach (var key in new[]
        {
            "Route", "Name", "QueryParameterName", "PermitsPerInterval", "Interval", "MaxHeldInbound",
        })
        {
            if (section.GetSection(key).GetChildren().Any())
            {
                errors.Add(
                    $"The caller '{callerId}' declares '{key}' as a block under 'CredProx:Callers', "
                    + "but it must be a single value. A block binds as absent, which would silently "
                    + "widen the caller's access — write the value as a string, or remove the key.");
            }
        }
    }

    private static void RejectScalar(IConfigurationSection section, string path, string callerId, List<string> errors)
    {
        if (!string.IsNullOrWhiteSpace(section.Value))
        {
            errors.Add(
                $"The caller '{callerId}' declares '{path}' as a single value under 'CredProx:Callers', "
                + "but it must be a list or a block. A single value binds as no restriction, which would "
                + "silently widen the caller's access — write it as a list or a block, or remove the key.");
        }
    }

    /// <summary>
    /// Checks one level under each <c>Keys:&lt;i&gt;</c> / <c>Operations:&lt;i&gt;</c> entry.
    /// <c>Methods</c> and <c>Paths</c> are leaf arrays — their children are indexed values
    /// not keys, and malformed entries there already fail their own validation.
    /// </summary>
    private static void RejectUnknownEntryKeys(
        IConfigurationSection parent, string parentName, HashSet<string> allowed, string callerId, List<string> errors)
    {
        foreach (var entry in parent.GetChildren())
        {
            foreach (var child in entry.GetChildren())
            {
                if (!allowed.Contains(child.Key))
                {
                    AddUnknownKeyError(errors, callerId, $"{parentName}:{entry.Key}:{child.Key}", allowed);
                }
            }
        }
    }

    private static void AddUnknownKeyError(List<string> errors, string callerId, string path, HashSet<string> allowed)
    {
        var known = string.Join(", ", allowed.Order(StringComparer.Ordinal));
        errors.Add(
            $"The caller '{callerId}' declares the unknown configuration key '{path}' under 'CredProx:Callers'. "
            + $"Known keys at that level: {known}. An unknown key is ignored by the binder, which would "
            + "silently weaken the caller's allow-list — fix the spelling or remove the key.");
    }

}

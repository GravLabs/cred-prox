using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Reflection;

namespace CredProx;

/// <summary>
/// The <c>CredProx</c> <see cref="ActivitySource"/> and <see cref="Meter"/>. Core instruments: token fetch success/failure, token
/// cache hit/miss, token fetch latency, caller budget rejections and kill-switch refusals,
/// plus the slice-D observability instruments: pipeline overhead, refusals by code,
/// configuration reload outcomes, the configuration generation gauge and scrub redactions.
/// The throttle, resilience and health instruments live with their features in
/// CredProx.Operations on a meter of the same name and version — listeners see one meter.
/// Tags carry names only — never a secret value.
/// </summary>
internal static class CredProxDiagnostics
{
    public const string ActivitySourceName = "CredProx";
    public const string MeterName = "CredProx";

    // The meter and source version come from the assembly's informational version, not a
    // hard-coded string: a released package reports the version it ships as.
    private static readonly string Version = ResolveVersion();

    private static string ResolveVersion()
    {
        var information = typeof(CredProxDiagnostics).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (string.IsNullOrEmpty(information))
        {
            return typeof(CredProxDiagnostics).Assembly.GetName().Version?.ToString() ?? "0.0.0";
        }

        // Informational versions carry a source build suffix after '+'; the meter version
        // is the package version alone.
        var plus = information.IndexOf('+', StringComparison.Ordinal);
        return plus >= 0 ? information[..plus] : information;
    }

    public static readonly ActivitySource ActivitySource = new(ActivitySourceName, Version);
    public static readonly Meter Meter = new(MeterName, Version);

    /// <summary>Token fetch attempts; tags: <c>credprox.credential</c>, <c>outcome</c>.</summary>
    public static readonly Counter<long> TokenFetches = Meter.CreateCounter<long>(
        "credprox.token.fetches",
        description: "Token fetch attempts by credential and outcome (success|failure).");

    /// <summary>Token cache results; tags: <c>credprox.credential</c>, <c>result</c>.</summary>
    public static readonly Counter<long> TokenCacheResults = Meter.CreateCounter<long>(
        "credprox.token.cache",
        description: "Token cache results by credential (hit|miss).");

    /// <summary>Token fetch duration in seconds; tag: <c>credprox.credential</c>.</summary>
    public static readonly Histogram<double> TokenFetchDuration = Meter.CreateHistogram<double>(
        "credprox.token.fetch.duration",
        unit: "s",
        description: "Wall-clock duration of token fetches by credential.");

    /// <summary>
    /// Caller budget rejections; tags: <c>credprox.caller</c>
    /// <c>credprox.cluster</c>.
    /// </summary>
    public static readonly Counter<long> CallerBudgetRejections = Meter.CreateCounter<long>(
        "credprox.caller_throttle.rejections",
        description: "Requests rejected with 429 by a caller's per-app request budget.");

    /// <summary>
    /// Kill-switch refusals; tags: <c>credprox.kind</c>
    /// (<c>caller</c> or <c>cluster</c>) plus the disabled id (<c>credprox.caller</c>
    /// or <c>credprox.cluster</c>).
    /// </summary>
    public static readonly Counter<long> KillSwitchRejections = Meter.CreateCounter<long>(
        "credprox.killswitch.rejections",
        description: "Requests refused by the kill switch with 503 (disabled caller or cluster).");

    /// <summary>
    /// Records one token fetch outcome: the success/failure counter and the duration
    /// histogram. Call with the stopwatch stopped.
    /// </summary>
    public static void RecordFetch(string credential, bool success, double seconds)
    {
        var tags = new KeyValuePair<string, object?>[2]
        {
            new("credprox.credential", credential),
            new("outcome", success ? "success" : "failure"),
        };
        TokenFetches.Add(1, tags);
        TokenFetchDuration.Record(seconds, new KeyValuePair<string, object?>("credprox.credential", credential));
    }

    /// <summary>Records one token cache result (hit or miss) for a credential.</summary>
    public static void RecordCacheResult(string credential, bool hit)
    {
        TokenCacheResults.Add(
            1,
            new KeyValuePair<string, object?>("credprox.credential", credential),
            new KeyValuePair<string, object?>("result", hit ? "hit" : "miss"));
    }

    /// <summary>
    /// CredProx's own request-feature cost before forwarding, in seconds; tags
    /// <c>credprox.route</c> and <c>outcome</c> (forwarded | refused). Excludes the
    /// upstream call by construction: the stopwatch stops before the forward.
    /// </summary>
    public static readonly Histogram<double> PipelineDuration = Meter.CreateHistogram<double>(
        "credprox.pipeline.duration",
        unit: "s",
        description: "Time CredProx's request features take before forwarding, by route and outcome.");

    /// <summary>
    /// Every problem response CredProx produces; tags <c>credprox.problem_code</c>,
    /// <c>credprox.route</c> and <c>credprox.caller</c> (bounded: registry caller ids or
    /// <c>anonymous</c>). The one counter to chart for refusals.
    /// </summary>
    public static readonly Counter<long> RequestsRefused = Meter.CreateCounter<long>(
        "credprox.requests.refused",
        description: "Requests refused by a CredProx problem response, by problem code, route and caller.");

    /// <summary>
    /// Configuration reload outcomes; tag <c>outcome</c> (applied | refused | held |
    /// unchanged).
    /// </summary>
    public static readonly Counter<long> ConfigReloads = Meter.CreateCounter<long>(
        "credprox.config.reloads",
        description: "Configuration reload outcomes (applied|refused|held|unchanged).");

    private static long _configGeneration;

    /// <summary>The current configuration generation; observed on every reload outcome.</summary>
    public static readonly ObservableGauge<long> ConfigGeneration = Meter.CreateObservableGauge<long>(
        "credprox.config.generation",
        () => Interlocked.Read(ref _configGeneration),
        description: "The current configuration generation; advances on every applied reload.");

    /// <summary>Bumps the generation after an applied reload; called under the registry's gate.</summary>
    internal static void AdvanceConfigGeneration() => Interlocked.Increment(ref _configGeneration);

    /// <summary>The current configuration generation; the gauge observes it.</summary>
    internal static long CurrentConfigGeneration => Interlocked.Read(ref _configGeneration);

    /// <summary>
    /// Scrubbing redactions; tags <c>credprox.route</c> and <c>credprox.credential</c>
    /// (the credential's name, never its value). A security signal worth an alert.
    /// </summary>
    public static readonly Counter<long> ScrubRedactions = Meter.CreateCounter<long>(
        "credprox.scrub.redactions",
        description: "Secret values redacted from upstream responses, by route and credential name.");

    // Every recorder guards on the instrument's Enabled and carries its tags in a
    // stack-only TagList: with no listener attached the whole record short-circuits and
    // nothing heap-allocates. The tag values are strings the request already holds (the
    // route id, the caller claim, the credential name) — never built here.
    /// <summary>Records one refused request against the refusal counter.</summary>
    internal static void RecordRefused(string code, string route, string caller)
    {
        if (!RequestsRefused.Enabled)
        {
            return;
        }

        var tags = new TagList { { "credprox.problem_code", code }, { "credprox.route", route }, { "credprox.caller", caller } };
        RequestsRefused.Add(1, tags);
    }

    /// <summary>Records one reload outcome; the gauge observes the current generation.</summary>
    internal static void RecordReload(string outcome)
    {
        if (!ConfigReloads.Enabled)
        {
            return;
        }

        var tags = new TagList { { "outcome", outcome } };
        ConfigReloads.Add(1, tags);
    }

    /// <summary>Records one redaction against the scrub counter.</summary>
    internal static void RecordRedaction(string route, string credential)
    {
        if (!ScrubRedactions.Enabled)
        {
            return;
        }

        var tags = new TagList { { "credprox.route", route }, { "credprox.credential", credential } };
        ScrubRedactions.Add(1, tags);
    }

    /// <summary>Records the pipeline overhead for one request.</summary>
    internal static void RecordPipelineDuration(double seconds, string route, string outcome)
    {
        if (!PipelineDuration.Enabled)
        {
            return;
        }

        var tags = new TagList { { "credprox.route", route }, { "outcome", outcome } };
        PipelineDuration.Record(seconds, tags);
    }

    /// <summary>
    /// Enriches the current request activity (the hosting or YARP span) with the CredProx
    /// tags. Adds no spans of its own; a null Activity.Current is a no-op.
    /// </summary>
    internal static void EnrichActivity(
        string route, string caller, string? credential, string? destination,
        string outcome, string? problemCode)
    {
        if (Activity.Current is not { IsAllDataRequested: true } activity)
        {
            return;
        }

        activity.SetTag("credprox.route", route);
        activity.SetTag("credprox.caller", caller);
        if (credential is not null)
        {
            activity.SetTag("credprox.credential", credential);
        }

        if (destination is not null)
        {
            activity.SetTag("credprox.destination", destination);
        }

        activity.SetTag("credprox.outcome", outcome);
        if (problemCode is not null)
        {
            activity.SetTag("credprox.problem_code", problemCode);
        }
    }
}

namespace CredProx.Tests;

using Xunit;

/// <summary>
/// M56 4d: the runs-alone collection for the two usage counters that carry no
/// attribution tag. credprox.usage.rejected_reports and credprox.usage.read_failures
/// are tagged with only credprox.reason (measured at 4d: every Add site in the readers,
/// the JSON walker and the peek stream passes exactly that one tag), so a MeterListener
/// cannot attribute a measurement to the emitting cell the way the resilience,
/// kill-switch, throttle, caller-budget, token-cache and pipeline tests attribute by
/// their unique cluster/caller/route ids. Isolation for these two counters is therefore
/// scheduling, not filtering — and it is PHASE-level, not merely membership-level: xunit
/// guarantees a DisableParallelization collection never runs in parallel against any
/// other test (its classes run after the parallel-eligible ones, one collection at a
/// time), so an emitter outside cannot contaminate these classes in either direction —
/// demonstrated at 4d, where a scratch emitter class outside the collection hammered
/// both counters through the whole window while the scoped run returned 106/106. The
/// guard cell pins the flag itself, because the flag, not the array, carries this
/// guarantee. Membership rule: every class that counts or emits either counter. Counters: CredProxSecPassMeteringUsageTests (CollectRejections and
/// CollectReadFailures, exact-count asserts). Emitters of rejected_reports:
/// CredProxSecPassMeteringUsageTests and CredProxMeteringFeatureTests (the
/// refused-report cell). Emitters of read_failures: CredProxSecPassMeteringUsageTests
/// and CredProxMeteringStreamTests (its throwing-peek cells feed both catch arms —
/// feed and complete — as a side effect of asserting the wire shape).
/// CredProxMeteringInstrumentsTests joins defensively — its Collect enables every
/// credprox.* instrument, but all five of its assertions predicate on the caller-id
/// tag, so it is immune today; it costs nothing here and stays in case that predicate
/// is ever loosened. CredProxUsageMetricsIsolationTests joins because its shape-pin
/// cell counts the counter. Checked and excluded: CredProxMeteringJsonReaderTests and
/// CredProxMeteringOpenAiJsonReaderTests feed 20-digit token counts, but the walker's
/// TryGetInt64 decline path emits nothing — only above-ceiling counts inside the long
/// range reach ReportRejection. Also excluded, by immunity rather than blindness:
/// CredProxDiagnosticsSurvivorTests and CredentialHealthTests enable by METER (their
/// predicates match CredProxDiagnostics.Meter or OperationsDiagnostics.Meter), and both
/// usage counters are created on OperationsDiagnostics.Meter (MeteringDiagnostics), so
/// these two classes DO receive them from any parallel emitter. The survivor class
/// (CredProxDiagnosticsSurvivorTests) is immune because it asserts presence filtered by
/// instrument name, and CredentialHealthTests because it registers only a double callback
/// while both counters are Counter&lt;long&gt;, which delivers nothing to it. What a class
/// outside this collection
/// reintroduces is exposure for ITSELF: the members stay segregated by the flag below, so
/// an unregistered emitter can pollute other unregistered classes (outside-vs-outside) but
/// not these members. The flake at 9bde94b was exactly that outside-vs-outside pair - the
/// SecPass refused-report cell's Assert.Single saw an extra above_ceiling measurement whose
/// only candidate emitter was CredProxMeteringFeatureTests' refused-report cell, never
/// confirmed by a natural reproduction. Adding a new tag to the instrument
/// instead is a library surface change and needs a decision, not a test edit.
/// </summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class UsageMetricsIsolation
{
    public const string Name = "CredProx.UsageMetrics";

    /// <summary>
    /// RULE FOR THE NEXT AUTHOR: a new test class that emits or listens on either of
    /// the two counters must join this array AND carry [Collection(Name)]. The guard
    /// cell checks only what is declared here: noticing that a new class shares the
    /// meter is a human step (the listener use and above-ceiling feeds live in method
    /// bodies, invisible to reflection) — this array is a declared registry, not a
    /// detector. What a missed join costs is scoped: the new class runs unprotected
    /// against outside emitters (outside-vs-outside pairs are the exposure); it
    /// CANNOT pollute the members listed here, because DisableParallelization
    /// phase-segregates them from everything outside — the guard cell pins that flag.
    /// </summary>
    public static readonly Type[] MeterSharingClasses =
    [
        typeof(CredProxSecPassMeteringUsageTests),
        typeof(CredProxMeteringFeatureTests),
        typeof(CredProxMeteringStreamTests),
        typeof(CredProxMeteringInstrumentsTests),
        typeof(CredProxUsageMetricsIsolationTests),
    ];
}

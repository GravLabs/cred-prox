namespace CredProx.Tests;

using System.Diagnostics.Metrics;
using System.Text;
using CredProx;
using Xunit;

/// <summary>
/// M56 4d guards for the runs-alone usage-counter collection. This class counts the
/// counter itself (the shape pin below), so it is itself a member of the isolation.
/// </summary>
[Collection(UsageMetricsIsolation.Name)]
public sealed class CredProxUsageMetricsIsolationTests
{
    private static byte[] B(string s) => Encoding.UTF8.GetBytes(s);

    /// <summary>
    /// SHAPE PIN, not a fix proof: while a listener is live on
    /// credprox.usage.rejected_reports, two deliberate refusals from two different
    /// reader kinds arrive as two measurements — the counter cannot attribute
    /// measurements to the emitting cell, which is exactly the premise the SecPass
    /// comment used to get wrong and why isolation there is scheduling, not filtering.
    /// Passes before and after the collection fix; that is the point.
    /// </summary>
    [Fact]
    public void LiveListenerOnRejectedReports_SeesEveryRefusal_RegardlessOfEmitter_ShapePin()
    {
        var seen = new List<(long Value, string Reason)>();
        using var listener = new MeterListener
        {
            InstrumentPublished = (instrument, l) =>
            {
                if (instrument.Name == "credprox.usage.rejected_reports")
                {
                    l.EnableMeasurementEvents(instrument);
                }
            },
        };
        listener.SetMeasurementEventCallback<long>((instrument, value, tags, _) =>
        {
            var reason = "";
            foreach (var tag in tags)
            {
                if (tag.Key == "credprox.reason")
                {
                    reason = tag.Value?.ToString() ?? "";
                }
            }

            seen.Add((value, reason));
        });
        listener.Start();

        var first = new OpenAiJsonUsageReader(new CredProxMeteringOptions { MaxReportedTokensPerField = 100 });
        first.Observe(B("""{"usage":{"prompt_tokens":500,"completion_tokens":1}}"""), endOfStream: true);

        var second = new AnthropicJsonUsageReader(new CredProxMeteringOptions { MaxReportedTokensPerField = 100 });
        second.Observe(B("""{"usage":{"input_tokens":400,"output_tokens":1}}"""), endOfStream: true);

        Assert.Equal(2, seen.Count);
        Assert.All(seen, s => Assert.Equal(1L, s.Value));
        Assert.All(seen, s => Assert.Equal("above_ceiling", s.Reason));
    }

    /// <summary>
    /// DECLARED-REGISTRY GUARD + FLAG PIN: every type listed in
    /// <see cref="UsageMetricsIsolation.MeterSharingClasses"/> carries
    /// [Collection(UsageMetricsIsolation.Name)]. It goes RED when one of those
    /// attributes is dropped, renamed or mistyped; it is SILENT about new classes —
    /// reflection does not see method bodies, so a new emitter or listener joins the
    /// registry as a human step (rule stated on the registry itself). The cell also
    /// pins the load-bearing flag: [CollectionDefinition(DisableParallelization =
    /// true)] on the collection. Per xunit that flag guarantees these classes never
    /// run in parallel against any other test — isolation is phase-level, so a
    /// forgotten new class can be polluted by outside emitters but cannot pollute the
    /// members. Flipping the flag false goes RED here with every attribute intact.
    /// </summary>
    [Fact]
    public void EveryDeclaredMeterSharingClass_CarriesTheIsolationCollection()
    {
        foreach (var type in UsageMetricsIsolation.MeterSharingClasses)
        {
            // Read the attribute's first ctor argument (the collection name) from
            // CustomAttributeData: version-independent — xunit v2 carries the name as
            // a trait, not a property, so there is nothing to read off the instance.
            var data = type.GetCustomAttributesData()
                .FirstOrDefault(a => a.AttributeType.FullName == "Xunit.CollectionAttribute");
            var declared = data is not null && data.ConstructorArguments.Count > 0
                ? data.ConstructorArguments[0].Value as string
                : null;

            Assert.True(
                declared == UsageMetricsIsolation.Name,
                $"{type.Name} shares credprox.usage.rejected_reports/read_failures and "
                + $"must carry [Collection(\"{UsageMetricsIsolation.Name}\")]; found "
                + $"{(declared is null ? "no Collection attribute" : $"\"{declared}\"")}.");
        }

        // The flag is the load-bearing half of the fix: without
        // DisableParallelization the array is a list of classes that merely share a
        // name. Read it the same v2-safe way — NamedArguments, not an instance.
        var definition = typeof(UsageMetricsIsolation).GetCustomAttributesData()
            .FirstOrDefault(a => a.AttributeType.FullName == "Xunit.CollectionDefinitionAttribute");
        var flagFound = false;
        var flagValue = false;
        if (definition is not null)
        {
            foreach (var named in definition.NamedArguments)
            {
                if (named.MemberName == "DisableParallelization")
                {
                    flagFound = true;
                    flagValue = named.TypedValue.Value as bool? == true;
                }
            }
        }

        Assert.True(
            flagFound && flagValue,
            "UsageMetricsIsolation must keep [CollectionDefinition(DisableParallelization = true)]: "
            + "that flag, not the registry array, guarantees these classes never run in parallel "
            + "against any other test - flipping it false keeps every declared attribute and "
            + "reintroduces the flake.");
    }
}

using Xunit;

namespace CredProx.LiveTests;

// A cell that reaches the real Google token endpoint and Drive API, gated on the
// machine-local env file (same discipline as AiGatewayLiveFactAttribute). Without a
// usable env file the cell skips loudly — the skip reason names the missing variable
// or mode problem, never a value — and the fixture is never constructed, so no host
// starts and no request can leave the machine. A usable env file is NOT proof a
// runner drives this process: it is resident by design on a host where live legs run
// at all, so the cell also requires the shared runner gate — the marker naming the
// google leg. The Drive about.get this vendor's live cell makes is free and needs no
// IAM role, so there is no billable arm here.
public sealed class GoogleLiveFactAttribute : FactAttribute, ILiveFactAttribute
{
    public GoogleLiveFactAttribute()
    {
        var probe = GoogleEnv.Probe();
        if (!probe.Available)
        {
            Skip = probe.SkipReason;
            return;
        }

        var problems = LiveRunnerGate.Problems(
            GoogleEnv.Vendor,
            Environment.GetEnvironmentVariable(LiveRunnerGate.RunnerVendorVariable));
        if (problems.Count > 0)
        {
            Skip = LiveRunnerGate.SkipReason(problems);
        }
    }
}

using Xunit;

namespace CredProx.LiveTests;

// A cell that reaches the real OpenAI API without spending, gated on the
// machine-local env file (same discipline as the other vendors' attributes).
// Without a usable env file the cell skips loudly — the skip reason names the
// missing variable or mode problem, never a value — and the fixture is never
// constructed, so no host starts and no request can leave the machine. A usable env
// file is NOT proof a runner drives this process: the cell also requires the shared
// runner gate — the marker naming the openai leg. This attribute gates the FREE
// model list only; the cells that chat (and can spend credits) additionally require
// the explicit CREDPROX_M56_BILLABLE=1 go-ahead (OpenAIBillableLiveFactAttribute).
public sealed class OpenAILiveFactAttribute : FactAttribute, ILiveFactAttribute
{
    public OpenAILiveFactAttribute()
    {
        var probe = OpenAIEnv.Probe();
        if (!probe.Available)
        {
            Skip = probe.SkipReason;
            return;
        }

        var problems = LiveRunnerGate.Problems(
            OpenAIEnv.Vendor,
            Environment.GetEnvironmentVariable(LiveRunnerGate.RunnerVendorVariable));
        if (problems.Count > 0)
        {
            Skip = LiveRunnerGate.SkipReason(problems);
        }
    }
}

// The openai vendor's billable legs: one tiny chat completion and one tiny streamed
// completion. Three gates, each skipping loudly, in the order that refuses cheapest
// first: the machine-local env file, then the shared runner gate (marker-only — no
// scratch is read), and last the explicit CREDPROX_M56_BILLABLE=1 go-ahead, which
// scripts/live-run.sh exports ONLY inside an openai run and ONLY when the central
// env file carries it (the strict M54 shape). Owner approval 2026-11-28 allows a few
// cents of credit: exactly two billable calls happen per run — one chat and one
// stream — and the cells print the count so the lead can confirm.
public sealed class OpenAIBillableLiveFactAttribute : FactAttribute, ILiveFactAttribute
{
    public OpenAIBillableLiveFactAttribute()
    {
        var probe = OpenAIEnv.Probe();
        if (!probe.Available)
        {
            Skip = probe.SkipReason;
            return;
        }

        var problems = LiveRunnerGate.Problems(
            OpenAIEnv.Vendor,
            Environment.GetEnvironmentVariable(LiveRunnerGate.RunnerVendorVariable));
        if (problems.Count > 0)
        {
            Skip = LiveRunnerGate.SkipReason(problems);
            return;
        }

        if (Environment.GetEnvironmentVariable("CREDPROX_M56_BILLABLE") != "1")
        {
            Skip = "billable by design: set CREDPROX_M56_BILLABLE=1 " +
                   "(in the central env file; the runner exports it only " +
                   "inside an openai leg) to spend one tiny chat completion " +
                   "and one tiny streamed completion (owner-approved 2026-11-28, the lead runs it)";
        }
    }
}

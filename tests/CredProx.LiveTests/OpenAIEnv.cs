namespace CredProx.LiveTests;

// The openai vendor's machine-local contract (same discipline as AiGatewayEnv): one
// variable, OPENAI_API_KEY, in the central ~/.config/credprox-live/live.env at mode
// exactly 600. The value is a provider API key used verbatim as the bearer value —
// no base64, no wrapping. Shape problems name the variable and the expectation only,
// never the value; a file that passes the file gate but carries a wrong-shape value
// FAILs in the cell, like every other vendor.
public static class OpenAIEnv
{
    public const string Vendor = "openai";

    public static readonly IReadOnlyList<string> RequiredKeys = ["OPENAI_API_KEY"];

    public static LiveEnvResult Probe() => LiveEnv.Probe(Vendor, RequiredKeys);

    // Shape problems only — names and reasons, never values. An OpenAI API key
    // starts with sk- and carries at least 20 further key characters.
    public static IReadOnlyList<string> ValueProblems(IReadOnlyDictionary<string, string> values)
    {
        var problems = new List<string>();
        if (values.TryGetValue("OPENAI_API_KEY", out var value))
        {
            if (value.Length < "sk-".Length + 20 ||
                !value.StartsWith("sk-", StringComparison.Ordinal))
            {
                problems.Add(
                    "OPENAI_API_KEY must be an OpenAI API key: starts with sk- and carries " +
                    "at least 20 further characters");
            }
        }

        return problems;
    }
}

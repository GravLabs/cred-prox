namespace CredProx.LiveTests;

// The google vendor's machine-local contract: three variables in the central
// ~/.config/credprox-live/live.env at mode exactly 600 — the service-account email
// (plain), its private key as base64 of the PEM from the JSON key's private_key
// field (scripts/live-credentials.sh extracts ONLY that field and never echoes it),
// and the project id (plain; named by the docs config only to identify the account,
// the Drive call itself does not need it). Shape problems name the variable and the
// expectation only, never the value.
public static class GoogleEnv
{
    public const string Vendor = "google";

    public static readonly IReadOnlyList<string> RequiredKeys =
        ["GOOGLE_SA_EMAIL", "GOOGLE_SA_PRIVATE_KEY_BASE64", "GOOGLE_PROJECT_ID"];

    public static LiveEnvResult Probe() => LiveEnv.Probe(Vendor, RequiredKeys);

    // Shape problems only — names and reasons, never values. The email is a
    // service-account address, the key is base64 whose decoded bytes carry a PEM
    // private-key header, the project id is a GCP id charset.
    public static IReadOnlyList<string> ValueProblems(IReadOnlyDictionary<string, string> values)
    {
        var problems = new List<string>();
        if (values.TryGetValue("GOOGLE_SA_EMAIL", out var email))
        {
            if (!email.Contains('@') ||
                !email.EndsWith(".gserviceaccount.com", StringComparison.Ordinal))
            {
                problems.Add(
                    "GOOGLE_SA_EMAIL must be a service-account address: " +
                    "name@...gserviceaccount.com");
            }
        }

        if (values.TryGetValue("GOOGLE_SA_PRIVATE_KEY_BASE64", out var key))
        {
            string? pem = null;
            try
            {
                pem = System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(key));
            }
            catch (FormatException)
            {
            }

            if (pem is null || !pem.Contains("-----BEGIN", StringComparison.Ordinal))
            {
                problems.Add(
                    "GOOGLE_SA_PRIVATE_KEY_BASE64 must be base64 of the " +
                    "service-account PEM private key " +
                    "(the JSON key's private_key field), " +
                    "filling scripts/live-credentials.sh's jsonkey prompt");
            }
        }

        if (values.TryGetValue("GOOGLE_PROJECT_ID", out var project))
        {
            if (project.Length == 0
                || project.Any(c => !char.IsLower(c) && !char.IsDigit(c) && c != '-'))
            {
                problems.Add(
                    "GOOGLE_PROJECT_ID must be a GCP project id " +
                    "(lowercase letters, digits, dashes)");
            }
        }

        return problems;
    }
}

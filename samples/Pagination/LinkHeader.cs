using System.Net.Http.Headers;

/// <summary>
/// Reads the RFC 8288 <c>Link</c> header: finds the target of the first link whose
/// <c>rel</c> includes <c>next</c>.
/// </summary>
public static class LinkHeader
{
    /// <summary>The raw <c>rel="next"</c> target (possibly relative), or null when there is none.</summary>
    public static string? FindNext(HttpResponseHeaders headers)
    {
        if (!headers.TryGetValues("Link", out var values))
        {
            return null;
        }

        foreach (var value in values)
        {
            foreach (var link in SplitTopLevel(value, ','))
            {
                if (TargetIfNext(link) is { } target)
                {
                    return target;
                }
            }
        }

        return null;
    }

    // One link-value: "<target>; param; param". The rel parameter is a space-separated
    // list of relation types, matched case-insensitively.
    private static string? TargetIfNext(string link)
    {
        var parts = SplitTopLevel(link, ';');
        if (parts.Count == 0)
        {
            return null;
        }

        var target = parts[0].Trim();
        if (target.Length < 2 || target[0] != '<' || target[^1] != '>')
        {
            return null;
        }

        foreach (var parameter in parts.Skip(1))
        {
            var equals = parameter.IndexOf('=');
            if (equals < 0 || !parameter[..equals].Trim().Equals("rel", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var relations = parameter[(equals + 1)..].Trim().Trim('"');
            if (relations.Split(' ', StringSplitOptions.RemoveEmptyEntries)
                .Any(r => r.Equals("next", StringComparison.OrdinalIgnoreCase)))
            {
                return target[1..^1];
            }
        }

        return null;
    }

    // Splits on the separator outside <...> and "..." so a URI or a quoted parameter may
    // contain it.
    private static List<string> SplitTopLevel(string value, char separator)
    {
        var parts = new List<string>();
        var start = 0;
        var inAngle = false;
        var inQuote = false;
        for (var i = 0; i < value.Length; i++)
        {
            switch (value[i])
            {
                case '<' when !inQuote:
                    inAngle = true;
                    break;
                case '>' when !inQuote:
                    inAngle = false;
                    break;
                case '"' when !inAngle:
                    inQuote = !inQuote;
                    break;
                default:
                    if (value[i] == separator && !inAngle && !inQuote)
                    {
                        parts.Add(value[start..i]);
                        start = i + 1;
                    }

                    break;
            }
        }

        parts.Add(value[start..]);
        return parts.Where(p => !string.IsNullOrWhiteSpace(p)).ToList();
    }
}

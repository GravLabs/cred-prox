using System.Buffers;
using System.Net.Http;
using System.Text;
using CredProx;
using Microsoft.Extensions.Configuration;

using SharpFuzz;

// Phase B harness, extended by the security pass: eleven targets, one
// per process, selected by argv:
// pathpatterns (default) | headerattach | scrub | sse | configkeys | parsers | media
// | usageopenai | usageanthropic | sseusageopenai | sseusageanthropic
// Each target is an invariant probe over a pure-or-cheap entry point; a crash means
// either an unexpected exception type or a broken post-condition (InvariantViolation).
// Documented validation rejections (ArgumentException/FormatException from the BCL
// header/query validators and the library's own guards) are swallowed on purpose —
// refusing malformed input is the contract, not a finding.
// `canary` flag = seeded-violation mode: pathpatterns throws on the exact admitted input
// "/allowed/x"; the four usage targets throw when the body contains CANARY-FIRE. Its only
// job is an execution witness — a run that dies on the marker and survives an empty stdin
// proves the BODY arrived in this process. The vacuous-witness incident (seeds
// passed as argv while SharpFuzz reads stdin) proved nothing precisely because no such
// witness existed. Inert without the flag, so fuzz runs never see it.
var canary = args.Contains("canary", StringComparer.Ordinal);
var target = args.FirstOrDefault(a => !a.Equals("canary", StringComparison.Ordinal)) ?? "pathpatterns";

switch (target)
{
    case "pathpatterns":
        Fuzzer.OutOfProcess.Run(path => PathGate(path, canary));
        break;
    case "headerattach":
        Fuzzer.OutOfProcess.Run(HeaderAttach);
        break;
    case "scrub":
        Fuzzer.OutOfProcess.Run(Scrub);
        break;
    case "sse":
        Fuzzer.OutOfProcess.Run(Sse);
        break;
    case "configkeys":
        Fuzzer.OutOfProcess.Run(ConfigKeys);
        break;
    case "parsers":
        Fuzzer.OutOfProcess.Run(Parsers);
        break;
    case "media":
        Fuzzer.OutOfProcess.Run(Media);
        break;
    case "usageopenai":
        Fuzzer.OutOfProcess.Run(input => UsageOpenAIJson(input, canary));
        break;
    case "usageanthropic":
        Fuzzer.OutOfProcess.Run(input => UsageAnthropicJson(input, canary));
        break;
    case "sseusageopenai":
        Fuzzer.OutOfProcess.Run(input => UsageOpenAISse(input, canary));
        break;
    case "sseusageanthropic":
        Fuzzer.OutOfProcess.Run(input => UsageAnthropicSse(input, canary));
        break;
    default:
        throw new ArgumentException($"unknown fuzz target: {target}");
}

// The path gate: a dot segment must never be admitted, whatever encoding tricks
// arrive. (Phase A invariant, unchanged.)
static void PathGate(string path, bool canary)
{
    var admitted = PathPatterns.IsSafePath(path, path)
        && PathPatterns.Matches(path, "/allowed/*");

    if (!admitted)
    {
        return;
    }

    if (canary)
    {
        if (path == "/allowed/x")
        {
            throw new InvalidOperationException("canary: seeded invariant violation");
        }

        return;
    }

    // Exact dot segments only (P-3 triage): the contract refuses the segments '.' and
    // '..', not every string containing two dots — RFC 3986 resolves only whole dot
    // segments, and '/allowed/a..' is a legal literal filename. The first oracle used
    // Contains("..") and crashed on that legal shape. The oracle strips a ';' matrix
    // parameter exactly as the gate now does, so the two keep the same view: an
    // admitted '..;x' is a dot segment the upstream normalizer will resolve, and a
    // legal 'a..;x' stays legal.
    foreach (var segment in path.Split('/', StringSplitOptions.RemoveEmptyEntries))
    {
        var parameter = segment.IndexOf(';');
        var bare = parameter >= 0 ? segment[..parameter] : segment;
        if (bare is "." or "..")
        {
            throw new InvariantViolation("admitted path contains a dot segment: " + path);
        }
    }
}

// Credential placement: an accepted (location, name, value) must attach exactly once,
// must never smuggle control characters, a cookie must stay a single pair, and a query
// value must never break its parameter boundary. Divergence between the public
// IsValidCookieName check and what Apply actually accepts is itself the finding.
static void HeaderAttach(string input)
{
    try
    {
        var lines = input.Split('\n');
        var location = lines.Length > 0 && int.TryParse(lines[0], out var l) && l is >= 0 and <= 2
            ? (CredentialLocation)l
            : CredentialLocation.Header;
        var name = lines.Length > 1 ? lines[1] : "X-Api-Key";
        var value = lines.Length > 2 ? string.Join("\n", lines.Skip(2)) : "v";

        var request = new HttpRequestMessage(HttpMethod.Get, "http://vendor.example/api");
        var cookieNameOk = CredentialAttacher.IsValidCookieName(name);
        // Mirrors Apply's contract: non-empty value (P-4 — an empty value attaches nothing
        // for BCL-known names) plus the ASCII/CTL safety rules.
        var cookieValueOk = value.Length > 0
            && value.All(static c => c is not (';' or '\r' or '\n' or '\0') && c < 0x7f);

        try
        {
            CredentialAttacher.Apply(request, location, name, value);
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException)
        {
            if (location == CredentialLocation.Cookie && cookieNameOk && cookieValueOk)
            {
                throw new InvariantViolation(
                    $"Apply rejected a cookie IsValidCookieName+value rules accept: name='{name}' value='{value}'");
            }

            return;
        }

        switch (location)
        {
            case CredentialLocation.Header:
                var values = request.Headers.GetValues(name).ToList();
                if (values.Count != 1 || values[0] != value)
                {
                    throw new InvariantViolation($"header not attached exactly once verbatim: {values.Count} values");
                }

                break;

            case CredentialLocation.Cookie:
                var cookies = request.Headers.GetValues("Cookie").ToList();
                if (cookies.Count != 1)
                {
                    throw new InvariantViolation($"more than one Cookie header: {cookies.Count}");
                }

                if (cookies[0] != name + "=" + value || cookies[0].Contains(';'))
                {
                    throw new InvariantViolation($"cookie pair broken: '{cookies[0]}'");
                }

                break;

            case CredentialLocation.Query:
                var uri = request.RequestUri!;
                if (uri.Fragment.Length > 0)
                {
                    throw new InvariantViolation($"query value escaped the parameter boundary (fragment set): {uri}");
                }

                if (uri.Query.Contains('\r') || uri.Query.Contains('\n'))
                {
                    throw new InvariantViolation($"raw control char in query: {uri.Query}");
                }

                var matches = uri.Query.TrimStart('?')
                    .Split('&', StringSplitOptions.RemoveEmptyEntries)
                    .Select(static pair => pair.Split('=', 2))
                    .Where(kv => kv.Length == 2 && Uri.UnescapeDataString(kv[0]) == name)
                    .ToList();
                if (matches.Count != 1 || Uri.UnescapeDataString(matches[0][1]) != value)
                {
                    throw new InvariantViolation($"query parameter not attached exactly once verbatim ({matches.Count})");
                }

                break;
        }
    }
    catch (Exception ex) when (ex is ArgumentException or FormatException or UriFormatException)
    {
        // documented validation rejects
    }
}

// Final-batch scrubbing: a registered secret never survives a batch that covers the
// whole pending buffer, and a body with no match passes through byte-identical. The same
// input then drives the JSON-escaped path (ScrubEscaped below).
static void Scrub(string input)
{
    var bytes = Encoding.UTF8.GetBytes(input);
    var patterns = Probe.Patterns;
    var pool = ArrayPool<byte>.Shared;
    var (batch, length, consumed) = SecretScrubber.ScrubBatch(bytes, bytes.Length, patterns, SecretScrubber.Replacement, pool);
    var emitted = batch.AsSpan(0, length);

    if (consumed != bytes.Length)
    {
        throw new InvariantViolation($"final batch consumed {consumed} of {bytes.Length}");
    }

    foreach (var secret in Probe.Secrets)
    {
        if (Probe.ContainsSequence(emitted, Encoding.UTF8.GetBytes(secret)))
        {
            throw new InvariantViolation($"secret survived final scrub: {secret}");
        }
    }

    // A replacement needs a full registered pattern in the buffer; if no secret is
    // present in the input at all, the emitted bytes must be the input bytes.
    var hadMatch = Probe.Secrets.Any(secret => Probe.ContainsSequence(bytes, Encoding.UTF8.GetBytes(secret)));
    if (!hadMatch && !emitted.SequenceEqual(bytes))
    {
        pool.Return(batch, clearArray: true);
        throw new InvariantViolation("no-match body not byte-identical");
    }

    ScrubEscaped(bytes, emitted, patterns, pool);
    pool.Return(batch, clearArray: true);
}

// The JSON-escaped sibling over the same input: it matches a decoded view on top of the
// raw bytes, so it must remove at least every secret the plain path removes, and with no
// backslash in the input (the view is then the raw bytes) it must emit exactly what the
// plain path emitted.
static void ScrubEscaped(byte[] bytes, ReadOnlySpan<byte> plainEmitted, byte[][] patterns, ArrayPool<byte> pool)
{
    var (batch, length, consumed) = SecretScrubber.ScrubBatchEscaped(bytes, bytes.Length, patterns, SecretScrubber.Replacement, pool);
    try
    {
        var emitted = batch.AsSpan(0, length);
        if (consumed != bytes.Length)
        {
            throw new InvariantViolation($"escaped final batch consumed {consumed} of {bytes.Length}");
        }

        foreach (var secret in Probe.Secrets)
        {
            if (Probe.ContainsSequence(emitted, Encoding.UTF8.GetBytes(secret)))
            {
                throw new InvariantViolation($"secret survived escaped final scrub: {secret}");
            }
        }

        if (bytes.AsSpan().IndexOf((byte)'\\') < 0 && !emitted.SequenceEqual(plainEmitted))
        {
            throw new InvariantViolation("escaped scrub diverged from plain scrub on a body with no escape");
        }
    }
    finally
    {
        pool.Return(batch, clearArray: true);
    }
}

// SSE scrubbing: per-event scrubbing may let a secret split across an event boundary
// survive (documented residue) — but the surviving bytes stay split by the delimiter,
// so a CONTIGUOUS secret must never appear in the output at any framing.
static void Sse(string input)
{
    if (input.Length > 600_000)
    {
        return; // keep the target away from buffer-cap stress; framing tests cover that
    }

    var bytes = Encoding.UTF8.GetBytes(input);
    using var inner = new MemoryStream(bytes);
    using var scrubbing = new EventScrubbingStream(inner, Probe.Secrets);
    using var output = new MemoryStream();
    scrubbing.CopyTo(output);
    var written = output.ToArray().AsSpan();

    foreach (var secret in Probe.Secrets)
    {
        if (Probe.ContainsSequence(written, Encoding.UTF8.GetBytes(secret)))
        {
            throw new InvariantViolation($"contiguous secret in SSE output: {secret}");
        }
    }
}

// Config key validation: an unknown key must be reported (never silently dropped),
// reports must be deterministic, and an error message must never echo a secret value.
static void ConfigKeys(string input)
{
    var key = input.Replace('\0', '?');
    var data = new Dictionary<string, string?>
    {
        ["CredProx:destinations:" + key] = Probe.SecretValue,
    };

    // The in-memory provider's dictionary is case-insensitive: adding a fixed
    // 'Allowed' row alongside a fuzzed key that differs from it only in case throws
    // ArgumentException at Build — a provider-level reject the catch below swallows,
    // leaving the seed with zero instrumented edges (afl reports that as 'No
    // instrumentation detected'). Skip the fixed row for those keys; the validator
    // still sees the fuzzed key and reports it against the accepted set.
    if (!string.Equals(key, "Allowed", StringComparison.OrdinalIgnoreCase))
    {
        data["CredProx:destinations:Allowed"] = "1";
    }

    List<string> Validate()
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(data).Build();
        var section = configuration.GetSection("CredProx:destinations");
        var errors = new List<string>();
        ConfigKeyValidator.RejectUnknownKeys(
            section,
            new Dictionary<string, Type?> { ["Allowed"] = null },
            "destination 'probe'",
            "CredProx:destinations",
            errors);
        return errors;
    }

    try
    {
        var first = Validate();
        var second = Validate();
        if (!first.SequenceEqual(second, StringComparer.Ordinal))
        {
            throw new InvariantViolation("config validation is nondeterministic");
        }

        foreach (var error in first)
        {
            if (error.Contains(Probe.SecretValue, StringComparison.Ordinal))
            {
                throw new InvariantViolation("validation error echoes a secret value");
            }
        }

        var known = string.Equals(key, "Allowed", StringComparison.OrdinalIgnoreCase);
        if (!known && key.Length > 0 && first.Count == 0)
        {
            throw new InvariantViolation($"unknown key silently accepted: '{key}'");
        }
    }
    catch (Exception ex) when (ex is ArgumentException or FormatException)
    {
        // provider-level rejects on malformed keys
    }
}

// Small parsers: HMAC component parsing and the canonical-string separator-injection
// probe. Media-type classification moved to its own target (Media).
static void Parsers(string input)
{
    try
    {
        // component token parsing: deterministic, and "header:" alone never parses
        if (HmacSigner.TryParseComponent(input, out var kind, out var argument))
        {
            if (!HmacSigner.TryParseComponent(input, out var kind2, out var argument2)
                || kind2 != kind || argument2 != argument)
            {
                throw new InvariantViolation("TryParseComponent nondeterministic");
            }

            if (kind == HmacComponentKind.Header && argument.Length == 0)
            {
                throw new InvariantViolation("header component accepted with empty argument");
            }
        }

        // canonical-string separator injection: two header layouts that are distinct
        // documents may only canonicalize identically if signing REFUSES (the boundary-
        // binding rule of the boundary-binding decision: strings differ OR signing
        // refuses — a collision without refusal is the finding).
        // Values go on with TryAddWithoutValidation, DELIBERATELY skipping the BCL header
        // validator: the validated shape was measured unreachable — a value
        // prefixed with the separator is unconstructable through Headers.Add, so every
        // input but the empty/separator-only shapes returned before any comparison and
        // this oracle could never fire. Skipping validation asks the canonical layer its
        // own question: can newline-bearing values collide two genuinely distinct
        // documents into one canonical string? (Production attach goes through validated
        // headers; that defence stays covered where it matters, by the unit battery.)
        var parts = input.Split('\u0001', 2);
        var v1 = parts[0];
        var v2 = parts.Length > 1 ? parts[1] : string.Empty;
        var options = new HmacOptions { Separator = "\n" };
        var components = new[] { (HmacComponentKind.Header, "X-A"), (HmacComponentKind.Header, "X-B") };
        var now = DateTimeOffset.UnixEpoch;
        var body = Array.Empty<byte>();

        var legit = new HttpRequestMessage(HttpMethod.Post, "http://vendor.example/api");
        var smuggled = new HttpRequestMessage(HttpMethod.Post, "http://vendor.example/api");
        legit.Headers.TryAddWithoutValidation("X-A", v1);
        legit.Headers.TryAddWithoutValidation("X-B", v2.Length == 0 ? string.Empty : "\n" + v2);
        smuggled.Headers.TryAddWithoutValidation("X-A", v1.Length == 0 ? string.Empty : v1 + "\n");
        smuggled.Headers.TryAddWithoutValidation("X-B", v2);

        // A refusal is the shipped fail-closed behaviour, not a crash: the oracle counts a
        // finding only when distinct documents collide WITHOUT either side refusing.
        var (legitCanonical, legitRefused) = TryBuild(components, legit, body, options, now);
        var (smuggledCanonical, smuggledRefused) = TryBuild(components, smuggled, body, options, now);
        if (!legitRefused && !smuggledRefused && legitCanonical == smuggledCanonical)
        {
            // Only a collision between genuinely distinct documents is a finding. When a
            // value is empty the ternaries above collapse both requests to the same header
            // set (carrying no separator either way), and an identical-document
            // 'collision' is an oracle artefact, not library behaviour.
            var legitPair = (
                string.Join(",", legit.Headers.GetValues("X-A")),
                string.Join(",", legit.Headers.GetValues("X-B")));
            var smuggledPair = (
                string.Join(",", smuggled.Headers.GetValues("X-A")),
                string.Join(",", smuggled.Headers.GetValues("X-B")));
            if (legitPair != smuggledPair)
            {
                throw new InvariantViolation($"separator smuggled through a header value without refusal: '{v1}' / '{v2}'");
            }
        }

    }
    catch (Exception ex) when (ex is ArgumentException or FormatException)
    {
        // documented validation rejects
    }

    // The boundary rule says a component carrying the separator REFUSES to sign; that
    // refusal is the shipped defence, so it is folded into a flag rather than reaching
    // the oracle as an unexpected exception. Any other exception still escapes (the
    // harness's crash signal).
    static (string Canonical, bool Refused) TryBuild(
        (HmacComponentKind, string)[] components, HttpRequestMessage request, byte[] body, HmacOptions options, DateTimeOffset now)
    {
        try
        {
            return (HmacSigner.BuildCanonicalString(components, request, body, options, now), false);
        }
        catch (HmacCanonicalAmbiguousException)
        {
            return (string.Empty, true);
        }
    }
}

// Media-type classification runs as its own target: inside the
// old combined shape it only ever saw fuzz-bytes that MediaTypeHeaderValue.TryParse
// refused, making the leg unreachable; its own corpus holds parseable media types so
// classification actually executes. Must not throw on a parsed value — an exception
// escaping here is the finding (nothing is caught).
// The leg used to re-call the three shipped predicates and compare the two results.
// That oracle is unfireable by construction — same pure calls, same argument — and a
// check that cannot fail is not kept. The leg
// now compares the shipped classification against an independent reading of the same
// documented mapping (the XML docs of ResponseBodies), computed here over the parsed
// value with its own string logic. A disagreement — from a change on either side — is
// the finding, and reddens the target inside the time box.
static void Media(string input)
{
    if (System.Net.Http.Headers.MediaTypeHeaderValue.TryParse(input, out var mediaType))
    {
        var shipped = (ResponseBodies.IsEventStream(mediaType), ResponseBodies.IsTextLike(mediaType), ResponseBodies.IsCharsetUtf8OrAscii(mediaType));
        var documented = DocumentedClassification(mediaType);
        if (shipped != documented)
        {
            throw new InvariantViolation($"media classification disagrees with the documented mapping for '{input}': shipped {shipped} vs documented {documented}");
        }
    }
}

// Independent restatement of the documented media-type mapping (ResponseBodies XML
// docs), sharing no code with the shipped predicates: event-stream iff the media type
// is text/event-stream; text-like iff text/* or the structured-text subtypes and the
// enumerated exact subtypes; charset ok iff blank or utf-8/utf8/us-ascii/ascii.
// Both sides read the same parsed MediaTypeHeaderValue, so the oracle compares the
// MAPPING, not the BCL parser's view of odd input.
static (bool EventStream, bool TextLike, bool CharsetOk) DocumentedClassification(System.Net.Http.Headers.MediaTypeHeaderValue mediaType)
{
    var mt = mediaType.MediaType;
    var eventStream = string.Equals(mt, "text/event-stream", StringComparison.OrdinalIgnoreCase);
    var textLike = false;
    if (!string.IsNullOrEmpty(mt))
    {
        if (mt.StartsWith("text/", StringComparison.OrdinalIgnoreCase))
        {
            textLike = true;
        }
        else
        {
            var slash = mt.IndexOf('/');
            if (slash >= 0)
            {
                var subtype = mt[(slash + 1)..];
                textLike = subtype.EndsWith("+json", StringComparison.OrdinalIgnoreCase)
                    || subtype.EndsWith("+xml", StringComparison.OrdinalIgnoreCase)
                    || subtype.EndsWith("+javascript", StringComparison.OrdinalIgnoreCase)
                    || IsOneOf(subtype, "json", "xml", "xhtml+xml", "javascript", "x-javascript", "ecmascript",
                        "x-www-form-urlencoded", "yaml", "x-yaml", "ndjson", "x-ndjson");
            }
        }
    }

    var charset = mediaType.CharSet;
    var charsetOk = string.IsNullOrWhiteSpace(charset)
        || IsOneOf(charset.Trim(), "utf-8", "utf8", "us-ascii", "ascii");
    return (eventStream, textLike, charsetOk);
}

static bool IsOneOf(string value, params string[] candidates)
{
    foreach (var candidate in candidates)
    {
        if (value.Equals(candidate, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }
    }

    return false;
}

// Usage metering: the four readers parse UNTRUSTED vendor bodies and
// streams on the hot path, and until now nothing fuzzed them (the sse target fuzzes the
// scrubber, not the readers). Per input the reader contract is: no exception escapes the
// reader (malformed JSON is refused INSIDE it — the JsonException catches on the parse
// and framing paths are part of the contract, so an escaping exception is a finding);
// a metered count is never non-positive (the shipped gate accepts only positive
// TryGetInt64 values, and the test battery documents zero and negative as unmetered);
// and no reading comes from bytes that do not contain the exact-name "usage" node —
// every reader gates on byte-ordinal "usage", so the substring is a necessary condition
// for any metering at all. The 600_000 gate mirrors Sse: the fuzz target stays away
// from buffer-cap stress (the 64 KiB per-event cap has its own cells); this probe feeds
// one chunk with endOfStream — per-chunk framing behavior is the framing cells' job.
static void UsageMeter(string input, IUsageReader reader, bool canary)
{
    // Execution witness (see the `canary` note at the top): in canary mode a body
    // carrying the marker dies here, before the reader is called, so the death cannot be
    // mistaken for a reader finding and the marker never perturbs fuzzing (the flag is
    // off in every fuzz invocation). Deliberately does NOT return early: the real
    // oracle below still runs on every input, so canary mode is a strict superset of a
    // normal run and cannot hide a real finding. The marker is a library-irrelevant
    // string (vendor JSON field name and value), so corpus and mutated inputs stay
    // behaviourally identical when the flag is off.
    if (canary && input.Contains("CANARY-FIRE", StringComparison.Ordinal))
    {
        throw new InvalidOperationException("canary: seeded invariant violation");
    }

    if (input.Length > 600_000)
    {
        return;
    }

    var bytes = Encoding.UTF8.GetBytes(input);
    reader.Observe(bytes, endOfStream: true);

    if (reader.InputTokens is <= 0 || reader.OutputTokens is <= 0)
    {
        throw new InvariantViolation(
            $"non-positive metered count: input={reader.InputTokens} output={reader.OutputTokens}");
    }

    if ((reader.InputTokens.HasValue || reader.OutputTokens.HasValue)
        && !input.Contains("usage", StringComparison.Ordinal))
    {
        throw new InvariantViolation("metered reading from a body without an exact-name usage node");
    }
}

static void UsageOpenAIJson(string input, bool canary) => UsageMeter(input, new OpenAiJsonUsageReader(), canary);

static void UsageAnthropicJson(string input, bool canary) => UsageMeter(input, new AnthropicJsonUsageReader(), canary);

static void UsageOpenAISse(string input, bool canary) => UsageMeter(input, new OpenAiSseUsageReader(), canary);

static void UsageAnthropicSse(string input, bool canary) => UsageMeter(input, new AnthropicSseUsageReader(), canary);

internal static class Probe
{
    public static readonly string[] Secrets = ["s3cr3t-value", "tok-abc"];

    public static readonly byte[][] Patterns = SecretScrubber.CompilePatterns(Secrets);

    public const string SecretValue = "SECRETVALUE-DO-NOT-ECHO";

    public static bool ContainsSequence(ReadOnlySpan<byte> haystack, ReadOnlySpan<byte> needle) =>
        haystack.IndexOf(needle) >= 0;
}

internal sealed class InvariantViolation : Exception
{
    public InvariantViolation(string message)
        : base(message)
    {
    }
}

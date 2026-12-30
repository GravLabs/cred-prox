using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;

namespace CredProx;

/// <summary>
/// Digests a provider's bound options into the token-cache fingerprint, so a reload that
/// changes anything deciding which token the vendor issues, or to whom, lands on a new
/// cache key. Each field is length-prefixed (with a distinct marker for null), so no two
/// different field lists can produce the same input bytes the way a plain separator join
/// can. Fields that may hold secret material go through <see cref="SecretField"/> first,
/// so no literal secret reaches the hash; the result is a truncated SHA-256.
/// </summary>
internal static class OptionsFingerprint
{
    // 128 bits keeps the key short while leaving accidental collisions out of reach.
    private const int DigestBytes = 16;

    private const string TemplatedPrefix = "{secret:";

    /// <summary>
    /// The fingerprint input for a field that may hold secret material (a client secret,
    /// signing key or password). A distributed cache stores the fingerprint, and a weak
    /// literal could be brute-forced back out of it, so a literal contributes only a fixed
    /// marker: a changed literal secret for the same client or user does not change whose
    /// token it is, and the identity fields already cover that. A whole-value
    /// <c>secret:name</c> reference contributes its text; a template with embedded
    /// <c>{secret:...}</c> references contributes only the reference names, never the
    /// literal text around them.
    /// </summary>
    internal static string? SecretField(string? value)
    {
        if (value is null)
        {
            return null;
        }

        // The same whole-value rule the template expander applies.
        if (value.StartsWith(SecretReferences.Prefix, StringComparison.Ordinal) &&
            !value.Contains(TemplatedPrefix, StringComparison.Ordinal))
        {
            return value;
        }

        var names = SecretReferences.FindInValue(value).ToList();
        if (names.Count == 0)
        {
            return "literal";
        }

        var builder = new StringBuilder("template");
        foreach (var name in names)
        {
            builder.Append(':').Append(name.Length).Append(':').Append(name);
        }

        return builder.ToString();
    }

    /// <summary>
    /// Returns the fingerprint of a bound options instance, computing it with
    /// <paramref name="compute"/> once per instance. The binder builds a fresh options
    /// instance on every bind and reload, so a changed configuration arrives as a new
    /// instance with its own fingerprint, while cache hits on the same instance skip the
    /// hash. Pass a static lambda so the callback itself does not allocate per call.
    /// </summary>
    internal static string ForBound<TOptions>(
        TOptions options,
        ConditionalWeakTable<TOptions, string>.CreateValueCallback compute)
        where TOptions : class =>
        BoundFingerprints<TOptions>.Table.GetValue(options, compute);

    // Weak keys: an options instance dropped by a reload takes its entry with it.
    private static class BoundFingerprints<TOptions>
        where TOptions : class
    {
        internal static readonly ConditionalWeakTable<TOptions, string> Table = new();
    }

    /// <summary>Returns the lowercase hex digest of <paramref name="fields"/>, in order.</summary>
    internal static string Compute(params ReadOnlySpan<string?> fields)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Span<byte> prefix = stackalloc byte[5];

        foreach (var field in fields)
        {
            if (field is null)
            {
                prefix[0] = 0;
                BinaryPrimitives.WriteInt32BigEndian(prefix[1..], 0);
                hash.AppendData(prefix);
                continue;
            }

            var bytes = Encoding.UTF8.GetBytes(field);
            prefix[0] = 1;
            BinaryPrimitives.WriteInt32BigEndian(prefix[1..], bytes.Length);
            hash.AppendData(prefix);
            hash.AppendData(bytes);
        }

        Span<byte> digest = stackalloc byte[32];
        hash.GetHashAndReset(digest);
        return Convert.ToHexStringLower(digest[..DigestBytes]);
    }
}

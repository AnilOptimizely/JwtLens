using System.Security.Cryptography;
using System.Text;

namespace JwtLens.Redaction;

/// <summary>
/// One-way protection for token values JwtLens must never store in clear text.
/// </summary>
internal static class TokenProtector
{
    // Per-process key: hashes correlate within one process but cannot be reversed by
    // hashing guessed subject IDs, and change on restart.
    private static readonly byte[] SubjectKey = RandomNumberGenerator.GetBytes(32);

    /// <summary>Prefix of protected subject values.</summary>
    public const string SubjectPrefix = "sub_";

    /// <summary>Returns a keyed, truncated HMAC-SHA256 of the subject, or null when empty.</summary>
    public static string? ProtectSubject(string? subject)
    {
        if (string.IsNullOrEmpty(subject))
            return null;

        var hash = HMACSHA256.HashData(SubjectKey, Encoding.UTF8.GetBytes(subject));
        return SubjectPrefix + Base64UrlEncode(hash.AsSpan(0, 12));
    }

    /// <summary>Returns a SHA-256 hash of the signature segment, or null when the token is unsigned.</summary>
    public static string? HashSignature(string rawToken)
    {
        var lastDot = rawToken.LastIndexOf('.');
        if (lastDot < 0 || lastDot == rawToken.Length - 1)
            return null;

        var hash = SHA256.HashData(Encoding.ASCII.GetBytes(rawToken[(lastDot + 1)..]));
        return "sha256:" + Base64UrlEncode(hash);
    }

    private static string Base64UrlEncode(ReadOnlySpan<byte> bytes)
    {
        return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }
}

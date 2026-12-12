using System.Text;

namespace JwtLens.Redaction;

/// <summary>
/// Removes credentials from request URIs before they are stored.
/// </summary>
internal static class UriRedactor
{
    public const string RedactedPlaceholder = "[REDACTED]";

    /// <summary>
    /// Redacts the values of <paramref name="sensitiveKeys"/> in the query string and drops any user info.
    /// </summary>
    public static string? Redact(string? uri, IReadOnlySet<string> sensitiveKeys)
    {
        if (string.IsNullOrEmpty(uri))
            return uri;

        var result = StripUserInfo(uri);

        var queryStart = result.IndexOf('?');
        if (queryStart < 0 || sensitiveKeys.Count == 0)
            return result;

        var fragmentStart = result.IndexOf('#', queryStart);
        var queryEnd = fragmentStart < 0 ? result.Length : fragmentStart;
        var query = result[(queryStart + 1)..queryEnd];

        var builder = new StringBuilder(result.Length);
        builder.Append(result, 0, queryStart + 1);

        var first = true;
        foreach (var pair in query.Split('&'))
        {
            if (!first)
                builder.Append('&');
            first = false;

            var equals = pair.IndexOf('=');
            var rawKey = equals < 0 ? pair : pair[..equals];
            var key = Uri.UnescapeDataString(rawKey.Replace('+', ' '));

            if (equals >= 0 && sensitiveKeys.Contains(key))
                builder.Append(rawKey).Append('=').Append(RedactedPlaceholder);
            else
                builder.Append(pair);
        }

        builder.Append(result, queryEnd, result.Length - queryEnd);
        return builder.ToString();
    }

    private static string StripUserInfo(string uri)
    {
        var schemeEnd = uri.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd < 0)
            return uri;

        var authorityStart = schemeEnd + 3;
        var authorityEnd = uri.IndexOfAny(['/', '?', '#'], authorityStart);
        if (authorityEnd < 0)
            authorityEnd = uri.Length;

        if (authorityEnd == authorityStart)
            return uri;

        var at = uri.LastIndexOf('@', authorityEnd - 1, authorityEnd - authorityStart);
        return at < 0 ? uri : uri[..authorityStart] + uri[(at + 1)..];
    }
}

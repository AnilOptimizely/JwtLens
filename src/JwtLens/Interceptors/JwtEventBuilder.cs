using JwtLens.Analysis;
using JwtLens.Configuration;
using JwtLens.Models;
using JwtLens.Redaction;
using Lens.Abstractions;

namespace JwtLens.Interceptors;

/// <summary>
/// Builds <see cref="CapturedJwt"/> instances from raw JWT tokens.
/// Shared logic between middleware, delegating handler, and the JwtBearer rejection hook.
/// The raw token is used only transiently here and is never stored.
/// </summary>
internal static class JwtEventBuilder
{
    /// <summary>
    /// Decodes a JWT and builds a fully analyzed <see cref="CapturedJwt"/> event.
    /// </summary>
    public static CapturedJwt Build(
        string rawToken,
        TokenDirection direction,
        string? requestUri,
        string? httpMethod,
        JwtLensOptions options,
        ClaimDiffTracker diffTracker,
        IRedactor redactor,
        JwtRejection? rejection = null)
    {
        var safeUri = UriRedactor.Redact(requestUri, options.SensitiveQueryKeys);
        var decodeResult = JwtDecoder.Decode(rawToken);

        if (!decodeResult.Success)
        {
            return new CapturedJwt
            {
                Direction = direction,
                RequestUri = safeUri,
                HttpMethod = httpMethod,
                DecodedSuccessfully = false,
                DecodeError = decodeResult.Error,
                Rejection = rejection
            };
        }

        var expiryResult = ExpiryAnalyzer.Analyze(decodeResult.Payload, options.WarnIfExpiresWithin);

        var algorithmWarnings = options.FlagWeakAlgorithms
            ? AlgorithmAnalyzer.Analyze(decodeResult.Algorithm, options.WeakAlgorithms)
            : [];

        decodeResult.Payload.TryGetValue("sub", out var rawSubject);
        var subject = TokenProtector.ProtectSubject(rawSubject);

        var redactedPayload = RedactPayload(decodeResult.Payload, subject, options.SensitiveClaimNames, redactor);

        var claimDiffs = options.TrackClaimDiffs
            ? diffTracker.TrackAndDiff(subject, redactedPayload)
            : [];

        return new CapturedJwt
        {
            Direction = direction,
            RequestUri = safeUri,
            HttpMethod = httpMethod,
            SignatureHash = decodeResult.HasSignature ? TokenProtector.HashSignature(rawToken) : null,
            Header = decodeResult.Header,
            Payload = redactedPayload,
            HasSignature = decodeResult.HasSignature,
            Algorithm = decodeResult.Algorithm,
            Subject = subject,
            ExpiresAt = expiryResult.ExpiresAt,
            IssuedAt = expiryResult.IssuedAt,
            IsExpired = expiryResult.IsExpired,
            IsExpiringSoon = expiryResult.IsExpiringSoon,
            TimeToExpiry = expiryResult.HasExpiry ? expiryResult.TimeToExpiry : null,
            AlgorithmWarnings = algorithmWarnings,
            ClaimDiffs = claimDiffs,
            DecodedSuccessfully = true,
            Rejection = rejection
        };
    }

    private static Dictionary<string, string> RedactPayload(
        Dictionary<string, string> payload,
        string? protectedSubject,
        HashSet<string> sensitiveClaimNames,
        IRedactor redactor)
    {
        var result = new Dictionary<string, string>(payload.Count);

        foreach (var (key, value) in payload)
        {
            if (key == "sub")
            {
                result[key] = protectedSubject ?? string.Empty;
            }
            else if (sensitiveClaimNames.Contains(key) || redactor.IsSensitive(key))
            {
                result[key] = redactor.Redact(value);
            }
            else
            {
                result[key] = value;
            }
        }

        return result;
    }
}

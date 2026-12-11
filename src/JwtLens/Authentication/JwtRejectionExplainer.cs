using System.Text.Json;
using System.Text.RegularExpressions;
using JwtLens.Models;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;

namespace JwtLens.Authentication;

/// <summary>
/// Turns <c>JwtBearer</c> validation failures into plain-language explanations.
/// </summary>
public static partial class JwtRejectionExplainer
{
    /// <summary>
    /// Explains a validation failure (or a missing token when <paramref name="exception"/> is null and
    /// <paramref name="tokenPresent"/> is false).
    /// </summary>
    /// <param name="scheme">The authentication scheme name.</param>
    /// <param name="exception">The validation exception, if any.</param>
    /// <param name="tokenPresent">Whether a bearer token was sent.</param>
    /// <param name="token">Values from the token.</param>
    /// <param name="expected">The API's validation settings.</param>
    /// <param name="now">The current time (for testability).</param>
    public static JwtRejection Explain(
        string? scheme,
        Exception? exception,
        bool tokenPresent,
        JwtTokenFacts token,
        JwtValidationSettings expected,
        DateTimeOffset? now = null)
    {
        var primary = Unwrap(exception);
        var reason = !tokenPresent && primary is null ? JwtRejectionReason.NoToken : Classify(primary);

        return new JwtRejection
        {
            Scheme = scheme,
            Reason = reason,
            ExceptionType = primary?.GetType().FullName,
            ErrorCode = primary is null ? null : ExtractErrorCode(primary.Message),
            Token = token,
            Expected = expected,
            Explanation = BuildExplanation(reason, scheme, primary, token, expected, now ?? DateTimeOffset.UtcNow)
        };
    }

    /// <summary>
    /// Classifies a validation exception.
    /// </summary>
    public static JwtRejectionReason Classify(Exception? exception) => exception switch
    {
        null => JwtRejectionReason.Unknown,
        SecurityTokenSignatureKeyNotFoundException => JwtRejectionReason.SignatureKeyNotFound,
        SecurityTokenInvalidSignatureException => JwtRejectionReason.InvalidSignature,
        SecurityTokenExpiredException => JwtRejectionReason.Expired,
        SecurityTokenNotYetValidException => JwtRejectionReason.NotYetValid,
        SecurityTokenNoExpirationException => JwtRejectionReason.NoExpiration,
        SecurityTokenInvalidLifetimeException => JwtRejectionReason.InvalidLifetime,
        SecurityTokenInvalidAudienceException => JwtRejectionReason.InvalidAudience,
        SecurityTokenInvalidIssuerException => JwtRejectionReason.InvalidIssuer,
        SecurityTokenInvalidAlgorithmException => JwtRejectionReason.InvalidAlgorithm,
        SecurityTokenInvalidTypeException => JwtRejectionReason.InvalidType,
        SecurityTokenReplayDetectedException => JwtRejectionReason.ReplayDetected,
        SecurityTokenDecryptionFailedException => JwtRejectionReason.DecryptionFailed,
        SecurityTokenMalformedException or ArgumentException => JwtRejectionReason.Malformed,
        _ => JwtRejectionReason.Unknown
    };

    /// <summary>
    /// Reads the validation settings from <see cref="JwtBearerOptions"/>. Never reads key material.
    /// </summary>
    public static JwtValidationSettings ReadSettings(JwtBearerOptions options)
    {
        var tvp = options.TokenValidationParameters ?? new TokenValidationParameters();

        var signingKeys = new List<SecurityKey>();
        if (tvp.IssuerSigningKey is not null)
            signingKeys.Add(tvp.IssuerSigningKey);
        if (tvp.IssuerSigningKeys is not null)
            signingKeys.AddRange(tvp.IssuerSigningKeys);

        return new JwtValidationSettings
        {
            Authority = options.Authority,
            ValidIssuers = Distinct([tvp.ValidIssuer, options.Configuration?.Issuer, .. tvp.ValidIssuers ?? []]),
            ValidAudiences = Distinct([options.Audience, tvp.ValidAudience, .. tvp.ValidAudiences ?? []]),
            ValidAlgorithms = Distinct([.. tvp.ValidAlgorithms ?? []]),
            ConfiguredKeyIds = Distinct([.. signingKeys.Select(k => k.KeyId)]),
            ValidateIssuer = tvp.ValidateIssuer,
            ValidateAudience = tvp.ValidateAudience,
            ValidateLifetime = tvp.ValidateLifetime,
            ClockSkew = tvp.ClockSkew
        };
    }

    /// <summary>
    /// Extracts validation-relevant values from a decoded token.
    /// </summary>
    public static JwtTokenFacts ReadToken(JwtDecodeResult? decoded)
    {
        if (decoded is not { Success: true })
            return new JwtTokenFacts();

        decoded.Payload.TryGetValue("iss", out var issuer);
        decoded.Payload.TryGetValue("aud", out var audience);
        decoded.Header.TryGetValue("kid", out var keyId);

        return new JwtTokenFacts
        {
            Issuer = issuer,
            Audiences = ParseAudiences(audience),
            ExpiresAt = ParseUnixTime(decoded.Payload, "exp"),
            NotBefore = ParseUnixTime(decoded.Payload, "nbf"),
            KeyId = keyId,
            Algorithm = decoded.Algorithm
        };
    }

    private static Exception? Unwrap(Exception? exception)
    {
        if (exception is not AggregateException aggregate)
            return exception;

        var inner = aggregate.Flatten().InnerExceptions;
        return inner.FirstOrDefault(e => Classify(e) != JwtRejectionReason.Unknown) ?? inner.FirstOrDefault();
    }

    private static string BuildExplanation(
        JwtRejectionReason reason,
        string? scheme,
        Exception? exception,
        JwtTokenFacts token,
        JwtValidationSettings expected,
        DateTimeOffset now)
    {
        switch (reason)
        {
            case JwtRejectionReason.NoToken:
                return $"The request has no bearer token, but the endpoint requires authentication with the '{scheme}' scheme. " +
                       "Send an 'Authorization: Bearer <token>' header.";

            case JwtRejectionReason.Expired:
            {
                var expires = (exception as SecurityTokenExpiredException)?.Expires is { } e && e != DateTime.MinValue
                    ? new DateTimeOffset(DateTime.SpecifyKind(e, DateTimeKind.Utc))
                    : token.ExpiresAt;
                var when = expires is { } exp ? $"at {Format(exp)} ({FormatDuration(now - exp)} ago)" : "already";
                return $"The token expired {when}. The API allows {FormatDuration(expected.ClockSkew)} of clock skew, " +
                       "so it was rejected. The client should get a new token (or refresh it); if the token was just issued, " +
                       "check that the client and server clocks agree.";
            }

            case JwtRejectionReason.NotYetValid:
            {
                var notBefore = (exception as SecurityTokenNotYetValidException)?.NotBefore is { } n && n != DateTime.MinValue
                    ? new DateTimeOffset(DateTime.SpecifyKind(n, DateTimeKind.Utc))
                    : token.NotBefore;
                var when = notBefore is { } nbf ? $"until {Format(nbf)} ({FormatDuration(nbf - now)} from now)" : "yet";
                return $"The token is not valid {when}. The API allows {FormatDuration(expected.ClockSkew)} of clock skew. " +
                       "The issuer's clock is probably ahead of this server's.";
            }

            case JwtRejectionReason.InvalidLifetime:
                return "The token's lifetime is invalid: its 'nbf' (not before) is after its 'exp' (expires). The issuer created a broken token.";

            case JwtRejectionReason.NoExpiration:
                return "The token has no 'exp' claim, and the API requires one (RequireExpirationTime). Issue tokens with an expiry.";

            case JwtRejectionReason.InvalidAudience:
            {
                var actual = (exception as SecurityTokenInvalidAudienceException)?.InvalidAudience is { Length: > 0 } a
                    ? a
                    : JoinOrNone(token.Audiences);
                var accepted = expected.ValidAudiences.Count > 0
                    ? $"this API accepts {Join(expected.ValidAudiences)}"
                    : "no audience is configured (set JwtBearerOptions.Audience or TokenValidationParameters.ValidAudience)";
                return $"The token's audience ({actual}) does not match: {accepted}. " +
                       "Request the token for this API's audience (resource/scope), or add the audience to the accepted list.";
            }

            case JwtRejectionReason.InvalidIssuer:
            {
                var actual = (exception as SecurityTokenInvalidIssuerException)?.InvalidIssuer is { Length: > 0 } i
                    ? $"'{i}'"
                    : token.Issuer is null ? "none" : $"'{token.Issuer}'";
                var accepted = expected.ValidIssuers.Count > 0
                    ? $"this API accepts {Join(expected.ValidIssuers)}"
                    : expected.Authority is not null
                        ? $"this API accepts the issuer published by the authority '{expected.Authority}'"
                        : "no issuer is configured (set TokenValidationParameters.ValidIssuer or Authority)";
                return $"The token's issuer ({actual}) does not match: {accepted}. " +
                       "The token probably comes from a different tenant, environment, or identity provider; check for trailing slashes and version segments (for example '/v2.0').";
            }

            case JwtRejectionReason.SignatureKeyNotFound:
            {
                var kid = token.KeyId is null ? "no key id ('kid')" : $"key id '{token.KeyId}'";
                var configured = expected.ConfiguredKeyIds.Count > 0
                    ? $"The configured key ids are {Join(expected.ConfiguredKeyIds)}."
                    : expected.Authority is not null
                        ? $"Keys come from the authority '{expected.Authority}' metadata."
                        : "No signing keys with ids are configured.";
                return $"The token was signed with {kid}, but no matching signing key was found. {configured} " +
                       "The issuer may have rotated its keys, or the token comes from a different issuer or tenant.";
            }

            case JwtRejectionReason.InvalidSignature:
                return "The token's signature does not match the configured signing keys. The token was signed by a different issuer, " +
                       "the configured key or secret is wrong, or the token was modified.";

            case JwtRejectionReason.InvalidAlgorithm:
            {
                var actual = (exception as SecurityTokenInvalidAlgorithmException)?.InvalidAlgorithm ?? token.Algorithm ?? "none";
                return $"The token uses algorithm '{actual}', which is not in the accepted algorithms ({JoinOrNone(expected.ValidAlgorithms)}).";
            }

            case JwtRejectionReason.InvalidType:
                return "The token's 'typ' header is not one of the accepted token types (TokenValidationParameters.ValidTypes). " +
                       "An ID token or other token type may have been sent instead of an access token.";

            case JwtRejectionReason.Malformed:
                return "The bearer value is not a well-formed JWT. Check that the client sends the access token itself, " +
                       "without extra quotes, whitespace, or a duplicated 'Bearer' prefix.";

            case JwtRejectionReason.ReplayDetected:
                return "The token was already used and replay detection rejected it. Send a fresh token.";

            case JwtRejectionReason.DecryptionFailed:
                return "The token is encrypted (JWE) and none of the configured decryption keys could decrypt it.";

            default:
                return exception is null
                    ? "Authentication failed for an unknown reason."
                    : $"Authentication failed with {exception.GetType().Name}" +
                      (ExtractErrorCode(exception.Message) is { } code ? $" ({code})." : ".");
        }
    }

    private static string? ExtractErrorCode(string message)
    {
        var match = ErrorCodeRegex().Match(message);
        return match.Success ? match.Value : null;
    }

    private static List<string> ParseAudiences(string? audience)
    {
        if (string.IsNullOrEmpty(audience))
            return [];

        if (audience.StartsWith('['))
        {
            try
            {
                return JsonSerializer.Deserialize<List<string>>(audience) ?? [];
            }
            catch (JsonException)
            {
            }
        }

        return [audience];
    }

    private static DateTimeOffset? ParseUnixTime(Dictionary<string, string> payload, string claim) =>
        payload.TryGetValue(claim, out var value) && long.TryParse(value, out var seconds)
            ? DateTimeOffset.FromUnixTimeSeconds(seconds)
            : null;

    private static List<string> Distinct(IEnumerable<string?> values) =>
        values.Where(v => !string.IsNullOrEmpty(v)).Select(v => v!).Distinct(StringComparer.Ordinal).ToList();

    private static string Join(IEnumerable<string> values) => string.Join(", ", values.Select(v => $"'{v}'"));

    private static string JoinOrNone(IReadOnlyCollection<string> values) => values.Count == 0 ? "none" : Join(values);

    private static string Format(DateTimeOffset value) => value.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss 'UTC'");

    private static string FormatDuration(TimeSpan duration)
    {
        duration = duration.Duration();
        if (duration.TotalDays >= 1) return $"{(int)duration.TotalDays}d {duration.Hours}h";
        if (duration.TotalHours >= 1) return $"{(int)duration.TotalHours}h {duration.Minutes}m";
        if (duration.TotalMinutes >= 1) return $"{(int)duration.TotalMinutes}m {duration.Seconds}s";
        return $"{(int)duration.TotalSeconds}s";
    }

    [GeneratedRegex(@"IDX\d{5}")]
    private static partial Regex ErrorCodeRegex();
}

using System.Text.Json.Serialization;

namespace JwtLens.Models;

/// <summary>
/// Why <c>JwtBearer</c> authentication rejected a request.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum JwtRejectionReason
{
    /// <summary>The failure could not be classified.</summary>
    Unknown = 0,

    /// <summary>No bearer token was sent to an endpoint that requires authentication.</summary>
    NoToken,

    /// <summary>The token's <c>exp</c> is in the past (beyond the allowed clock skew).</summary>
    Expired,

    /// <summary>The token's <c>nbf</c> is in the future (beyond the allowed clock skew).</summary>
    NotYetValid,

    /// <summary>The token's lifetime is invalid, for example <c>nbf</c> after <c>exp</c>.</summary>
    InvalidLifetime,

    /// <summary>The token has no <c>exp</c> claim but one is required.</summary>
    NoExpiration,

    /// <summary>The token's <c>aud</c> is not one of the accepted audiences.</summary>
    InvalidAudience,

    /// <summary>The token's <c>iss</c> is not one of the accepted issuers.</summary>
    InvalidIssuer,

    /// <summary>No configured signing key matches the token's <c>kid</c>.</summary>
    SignatureKeyNotFound,

    /// <summary>The signature did not validate against the configured keys.</summary>
    InvalidSignature,

    /// <summary>The token's <c>alg</c> is not in the accepted algorithms.</summary>
    InvalidAlgorithm,

    /// <summary>The token's <c>typ</c> header is not accepted.</summary>
    InvalidType,

    /// <summary>The bearer value is not a well-formed JWT.</summary>
    Malformed,

    /// <summary>The token was already used and replay detection rejected it.</summary>
    ReplayDetected,

    /// <summary>The token is encrypted and could not be decrypted.</summary>
    DecryptionFailed
}

/// <summary>
/// Explains why <c>JwtBearer</c> authentication rejected a token.
/// Contains validation settings (issuers, audiences, flags) but never key material.
/// </summary>
public sealed class JwtRejection
{
    /// <summary>The authentication scheme that rejected the request.</summary>
    public string? Scheme { get; init; }

    /// <summary>The classified reason.</summary>
    public JwtRejectionReason Reason { get; init; }

    /// <summary>A plain-language explanation of the mismatch and how to fix it.</summary>
    public string Explanation { get; init; } = string.Empty;

    /// <summary>The full name of the validation exception type, if any.</summary>
    public string? ExceptionType { get; init; }

    /// <summary>
    /// The IdentityModel error code (for example <c>IDX10223</c>), if any. The raw exception message is not
    /// stored because it can include token contents when PII logging is enabled.
    /// </summary>
    public string? ErrorCode { get; init; }

    /// <summary>What the token presented.</summary>
    public JwtTokenFacts Token { get; init; } = new();

    /// <summary>What the API expected.</summary>
    public JwtValidationSettings Expected { get; init; } = new();
}

/// <summary>
/// Validation-relevant values taken from the rejected token.
/// </summary>
public sealed class JwtTokenFacts
{
    /// <summary>The <c>iss</c> claim.</summary>
    public string? Issuer { get; init; }

    /// <summary>The <c>aud</c> claim values.</summary>
    public List<string> Audiences { get; init; } = [];

    /// <summary>The <c>exp</c> claim.</summary>
    public DateTimeOffset? ExpiresAt { get; init; }

    /// <summary>The <c>nbf</c> claim.</summary>
    public DateTimeOffset? NotBefore { get; init; }

    /// <summary>The <c>kid</c> header.</summary>
    public string? KeyId { get; init; }

    /// <summary>The <c>alg</c> header.</summary>
    public string? Algorithm { get; init; }
}

/// <summary>
/// The <c>TokenValidationParameters</c> values relevant to a rejection. Never includes keys or secrets.
/// </summary>
public sealed class JwtValidationSettings
{
    /// <summary>The configured authority, whose metadata supplies issuers and keys at runtime.</summary>
    public string? Authority { get; init; }

    /// <summary>Accepted issuers configured in <c>ValidIssuer</c>/<c>ValidIssuers</c>.</summary>
    public List<string> ValidIssuers { get; init; } = [];

    /// <summary>Accepted audiences configured in <c>Audience</c>, <c>ValidAudience</c>, or <c>ValidAudiences</c>.</summary>
    public List<string> ValidAudiences { get; init; } = [];

    /// <summary>Accepted algorithms, if restricted.</summary>
    public List<string> ValidAlgorithms { get; init; } = [];

    /// <summary>Key IDs (<c>kid</c>) of statically configured signing keys. Key material is never recorded.</summary>
    public List<string> ConfiguredKeyIds { get; init; } = [];

    /// <summary>Whether the issuer is validated.</summary>
    public bool ValidateIssuer { get; init; }

    /// <summary>Whether the audience is validated.</summary>
    public bool ValidateAudience { get; init; }

    /// <summary>Whether the lifetime is validated.</summary>
    public bool ValidateLifetime { get; init; }

    /// <summary>The allowed clock skew.</summary>
    public TimeSpan ClockSkew { get; init; }
}

namespace JwtLens.Models;

/// <summary>
/// Represents a captured and decoded JWT event.
/// </summary>
public sealed class CapturedJwt
{
    /// <summary>Unique identifier for this captured event.</summary>
    public Guid Id { get; init; } = Guid.NewGuid();

    /// <summary>When the token was captured.</summary>
    public DateTimeOffset CapturedAt { get; init; } = DateTimeOffset.UtcNow;

    /// <summary>Direction of the request (inbound or outbound).</summary>
    public required TokenDirection Direction { get; init; }

    /// <summary>The request URI associated with this token. Sensitive query values and user info are redacted.</summary>
    public string? RequestUri { get; init; }

    /// <summary>The HTTP method of the associated request.</summary>
    public string? HttpMethod { get; init; }

    /// <summary>
    /// SHA-256 hash of the signature segment, for correlating the same token across events.
    /// The raw token and its signature are never stored. Null when the token is unsigned.
    /// </summary>
    public string? SignatureHash { get; init; }

    /// <summary>Decoded JWT header claims.</summary>
    public Dictionary<string, string> Header { get; init; } = new();

    /// <summary>
    /// Decoded JWT payload claims. Sensitive values are redacted and <c>sub</c> is replaced with
    /// the same one-way hash as <see cref="Subject"/>.
    /// </summary>
    public Dictionary<string, string> Payload { get; init; } = new();

    /// <summary>Whether the token has a signature segment.</summary>
    public bool HasSignature { get; init; }

    /// <summary>The algorithm specified in the header.</summary>
    public string? Algorithm { get; init; }

    /// <summary>
    /// One-way hash of the <c>sub</c> claim (keyed per process), used for claim diff tracking.
    /// Equal subjects produce equal hashes until the app restarts.
    /// </summary>
    public string? Subject { get; init; }

    /// <summary>Token expiration time, if present.</summary>
    public DateTimeOffset? ExpiresAt { get; init; }

    /// <summary>Token issued-at time, if present.</summary>
    public DateTimeOffset? IssuedAt { get; init; }

    /// <summary>Whether the token is expired at time of capture.</summary>
    public bool IsExpired { get; init; }

    /// <summary>Whether the token is expiring within the configured warning threshold.</summary>
    public bool IsExpiringSoon { get; init; }

    /// <summary>Time remaining until expiry (null if no exp claim).</summary>
    public TimeSpan? TimeToExpiry { get; init; }

    /// <summary>Algorithm warnings detected for this token.</summary>
    public List<JwtAlgorithmWarning> AlgorithmWarnings { get; init; } = [];

    /// <summary>Claim differences from the previous token for the same subject.</summary>
    public List<ClaimDiff> ClaimDiffs { get; init; } = [];

    /// <summary>Whether decoding was successful.</summary>
    public bool DecodedSuccessfully { get; init; }

    /// <summary>Error message if decoding failed.</summary>
    public string? DecodeError { get; init; }

    /// <summary>
    /// Why <c>JwtBearer</c> authentication rejected this token, or null if it was not rejected
    /// (or rejection explanations are disabled).
    /// </summary>
    public JwtRejection? Rejection { get; internal set; }
}

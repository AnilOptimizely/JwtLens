namespace JwtLens.Configuration;

/// <summary>
/// Options for configuring the JwtLens middleware and analysis features.
/// </summary>
public sealed class JwtLensOptions
{
    /// <summary>
    /// Master switch to enable/disable all JwtLens functionality.
    /// When false, the middleware and handler become pass-throughs.
    /// JwtLens is also inert when the environment is not in <see cref="AllowedEnvironments"/>.
    /// Default: true.
    /// </summary>
    public bool IsEnabled { get; set; } = true;

    /// <summary>
    /// Tokens expiring within this threshold will trigger a warning.
    /// Default: 5 minutes.
    /// </summary>
    public TimeSpan WarnIfExpiresWithin { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Whether to track claim diffs between consecutive tokens for the same subject.
    /// Default: true.
    /// </summary>
    public bool TrackClaimDiffs { get; set; } = true;

    /// <summary>
    /// Whether to flag weak or dangerous algorithms (e.g., "none", "HS256").
    /// Default: true.
    /// </summary>
    public bool FlagWeakAlgorithms { get; set; } = true;

    /// <summary>
    /// Maximum number of JWT events to keep in the in-memory store.
    /// Default: 200.
    /// </summary>
    public int MaxStoredEvents { get; set; } = 200;

    /// <summary>
    /// Whether to capture JWTs from outbound HttpClient requests.
    /// Default: true.
    /// </summary>
    public bool CaptureOutboundTokens { get; set; } = true;

    /// <summary>
    /// Whether to capture JWTs from inbound ASP.NET Core requests.
    /// Default: true.
    /// </summary>
    public bool CaptureInboundTokens { get; set; } = true;

    /// <summary>
    /// Claim names whose values should be redacted in stored snapshots.
    /// The <c>sub</c> claim is always replaced with a one-way hash and does not need to be listed here.
    /// </summary>
    public HashSet<string> SensitiveClaimNames { get; set; } = new(StringComparer.OrdinalIgnoreCase)
    {
        "email",
        "phone_number",
        "address",
        "birthdate",
        "name",
        "given_name",
        "family_name",
        "preferred_username",
        "upn",
        "unique_name",
        "oid"
    };

    /// <summary>
    /// Query string keys whose values are redacted in the recorded request URI.
    /// </summary>
    public HashSet<string> SensitiveQueryKeys { get; set; } = new(StringComparer.OrdinalIgnoreCase)
    {
        "access_token",
        "id_token",
        "refresh_token",
        "token",
        "code",
        "client_secret",
        "password",
        "api_key",
        "apikey",
        "key",
        "sig",
        "signature"
    };

    /// <summary>
    /// Environments where JwtLens is allowed to run.
    /// When empty, JwtLens runs only in <c>Development</c>
    /// (<see cref="Lens.Abstractions.EnvironmentGuard.DefaultAllowedEnvironments"/>).
    /// Add <c>"*"</c> to explicitly allow every environment.
    /// </summary>
    public List<string> AllowedEnvironments { get; set; } = [];

    /// <summary>
    /// Whether to serve the read-only token API at <c>{ApiPath}/api/tokens</c>.
    /// The API is only served when JwtLens is active in the current environment.
    /// Default: true.
    /// </summary>
    public bool EnableApi { get; set; } = true;

    /// <summary>
    /// Base path for the read-only token API.
    /// Default: <c>/_jwtlens</c>.
    /// </summary>
    public string ApiPath { get; set; } = "/_jwtlens";

    /// <summary>
    /// Whether to explain why <c>JwtBearer</c> authentication rejected a token by hooking
    /// <c>JwtBearerEvents.OnAuthenticationFailed</c> and <c>OnChallenge</c>.
    /// Default: true.
    /// </summary>
    public bool ExplainRejections { get; set; } = true;

    /// <summary>
    /// Algorithms considered weak or dangerous that will trigger warnings.
    /// Default includes "none" and "HS256".
    /// </summary>
    public HashSet<string> WeakAlgorithms { get; set; } = new(StringComparer.OrdinalIgnoreCase)
    {
        "none",
        "HS256"
    };
}

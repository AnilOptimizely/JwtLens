using System.Globalization;
using System.Reflection;
using JwtLens.Storage;
using Lens.Abstractions;

namespace JwtLens;

/// <summary>
/// Implements <see cref="ILensDiagnosticsContributor"/> to expose JwtLens data to the shared dashboard.
/// All values are redacted: the subject is a per-process hash and no token or signature is exposed.
/// </summary>
public sealed class JwtLensDiagnosticsContributor : ILensDiagnosticsContributor
{
    private static readonly string? PackageVersion = GetPackageVersion();
    private readonly IJwtEventStore _store;
    private readonly JwtLensActivation? _activation;

    /// <summary>
    /// Initializes a new instance of <see cref="JwtLensDiagnosticsContributor"/>.
    /// </summary>
    /// <param name="store">The event store.</param>
    /// <param name="activation">Optional activation; when inactive, no snapshot is returned.</param>
    public JwtLensDiagnosticsContributor(IJwtEventStore store, JwtLensActivation? activation = null)
    {
        _store = store;
        _activation = activation;
    }

    /// <inheritdoc />
    public LensPackageMetadata Metadata { get; } = new("JwtLens", "JWT Lens")
    {
        Description = "Decodes, analyzes, and explains JWTs flowing through your pipeline.",
        Version = PackageVersion
    };

    /// <inheritdoc />
    public LensDiagnosticsSnapshot? GetLatestSnapshot()
    {
        if (_activation is { IsActive: false })
            return null;

        var events = _store.GetAll();
        if (events.Count == 0)
            return null;

        var latest = events[^1];
        var rejected = events.Where(e => e.Rejection is not null).ToList();

        var data = new Dictionary<string, string>
        {
            ["StoredEvents"] = Count(events.Count),
            ["ExpiredTokens"] = Count(events.Count(e => e.IsExpired)),
            ["ExpiringSoonTokens"] = Count(events.Count(e => e.IsExpiringSoon)),
            ["TokensWithAlgorithmWarnings"] = Count(events.Count(e => e.AlgorithmWarnings.Count > 0)),
            ["RejectedTokens"] = Count(rejected.Count),
            ["LatestTokenAlgorithm"] = latest.Algorithm ?? "unknown",
            ["LatestTokenSubject"] = latest.Subject ?? "unknown",
            ["LatestTokenDirection"] = latest.Direction.ToString(),
            ["LatestTokenIssuer"] = latest.Payload.GetValueOrDefault("iss") ?? "unknown",
            ["LatestTokenAudience"] = latest.Payload.GetValueOrDefault("aud") ?? "unknown",
            ["LatestTokenExpiresAt"] = latest.ExpiresAt?.ToString("O", CultureInfo.InvariantCulture) ?? "unknown"
        };

        if (rejected.Count > 0)
        {
            var latestRejected = rejected[^1];
            data["LatestRejectionReason"] = latestRejected.Rejection!.Reason.ToString();
            data["LatestRejectionExplanation"] = latestRejected.Rejection.Explanation;
            data["LatestRejectionAt"] = latestRejected.CapturedAt.ToString("O", CultureInfo.InvariantCulture);
        }

        return new LensDiagnosticsSnapshot("JwtLens")
        {
            EventCount = _store.TotalCaptured,
            Data = data
        };
    }

    private static string Count(int value) => value.ToString(CultureInfo.InvariantCulture);

    private static string? GetPackageVersion()
    {
        var informationalVersion = typeof(JwtLensDiagnosticsContributor).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?
            .InformationalVersion;

        if (string.IsNullOrEmpty(informationalVersion))
            return null;

        var commitSeparatorIndex = informationalVersion.IndexOf('+');
        return commitSeparatorIndex >= 0
            ? informationalVersion[..commitSeparatorIndex]
            : informationalVersion;
    }
}

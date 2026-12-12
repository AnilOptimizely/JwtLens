using JwtLens.Analysis;
using JwtLens.Configuration;
using JwtLens.Interceptors;
using JwtLens.Models;
using JwtLens.Redaction;
using JwtLens.Storage;
using Lens.Abstractions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;

namespace JwtLens;

/// <summary>
/// Builds, stores, and de-duplicates captured JWT events for all JwtLens capture points.
/// </summary>
public sealed class JwtCaptureService
{
    private static readonly object RequestEventKey = new();

    private readonly IJwtEventStore _store;
    private readonly IOptionsMonitor<JwtLensOptions> _optionsMonitor;
    private readonly ClaimDiffTracker _diffTracker;
    private readonly IRedactor _redactor;

    /// <summary>
    /// Initializes a new instance of <see cref="JwtCaptureService"/>.
    /// </summary>
    public JwtCaptureService(
        IJwtEventStore store,
        IOptionsMonitor<JwtLensOptions> optionsMonitor,
        ClaimDiffTracker diffTracker,
        IRedactor redactor,
        JwtLensActivation activation)
    {
        _store = store;
        _optionsMonitor = optionsMonitor;
        _diffTracker = diffTracker;
        _redactor = redactor;
        Activation = activation;
    }

    /// <summary>Whether JwtLens is active.</summary>
    public JwtLensActivation Activation { get; }

    /// <summary>The current options.</summary>
    public JwtLensOptions Options => _optionsMonitor.CurrentValue;

    /// <summary>The event store.</summary>
    public IJwtEventStore Store => _store;

    internal CapturedJwt Capture(
        string rawToken,
        TokenDirection direction,
        string? requestUri,
        string? httpMethod,
        JwtRejection? rejection = null)
    {
        var captured = JwtEventBuilder.Build(
            rawToken, direction, requestUri, httpMethod, Options, _diffTracker, _redactor, rejection);
        _store.Add(captured);
        return captured;
    }

    internal CapturedJwt CaptureWithoutToken(string? requestUri, string? httpMethod, JwtRejection rejection)
    {
        var captured = new CapturedJwt
        {
            Direction = TokenDirection.Inbound,
            RequestUri = UriRedactor.Redact(requestUri, Options.SensitiveQueryKeys),
            HttpMethod = httpMethod,
            DecodedSuccessfully = false,
            DecodeError = "No bearer token was sent.",
            Rejection = rejection
        };
        _store.Add(captured);
        return captured;
    }

    internal static CapturedJwt? GetRequestEvent(HttpContext context) =>
        context.Items.TryGetValue(RequestEventKey, out var value) ? value as CapturedJwt : null;

    internal static void SetRequestEvent(HttpContext context, CapturedJwt captured) =>
        context.Items[RequestEventKey] = captured;

    internal static string BuildRequestUri(HttpRequest request) =>
        $"{request.Scheme}://{request.Host}{request.PathBase}{request.Path}{request.QueryString}";
}

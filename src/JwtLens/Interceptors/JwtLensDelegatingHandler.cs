using JwtLens.Analysis;
using JwtLens.Models;

namespace JwtLens.Interceptors;

/// <summary>
/// A <see cref="DelegatingHandler"/> that captures JWTs from outbound HTTP requests.
/// </summary>
public sealed class JwtLensDelegatingHandler : DelegatingHandler
{
    private readonly JwtCaptureService _capture;

    /// <summary>
    /// Initializes a new instance of <see cref="JwtLensDelegatingHandler"/>.
    /// </summary>
    public JwtLensDelegatingHandler(JwtCaptureService capture)
    {
        _capture = capture;
    }

    /// <inheritdoc />
    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        if (_capture.Activation.IsActive && _capture.Options.CaptureOutboundTokens)
        {
            var authHeader = request.Headers.Authorization?.ToString();
            var token = JwtDecoder.ExtractBearerToken(authHeader);

            if (token is not null)
            {
                _capture.Capture(
                    token,
                    TokenDirection.Outbound,
                    request.RequestUri?.ToString(),
                    request.Method.Method);
            }
        }

        return await base.SendAsync(request, cancellationToken);
    }
}

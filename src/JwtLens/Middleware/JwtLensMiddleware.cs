using System.Text.Json;
using System.Text.Json.Serialization;
using JwtLens.Analysis;
using JwtLens.Configuration;
using JwtLens.Models;
using Microsoft.AspNetCore.Http;

namespace JwtLens.Middleware;

/// <summary>
/// ASP.NET Core middleware that inspects inbound requests for JWT bearer tokens and serves the
/// read-only token API at <c>{ApiPath}/api/tokens</c>.
/// </summary>
public sealed class JwtLensMiddleware
{
    internal static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly RequestDelegate _next;
    private readonly JwtCaptureService _capture;

    /// <summary>
    /// Initializes a new instance of <see cref="JwtLensMiddleware"/>.
    /// </summary>
    public JwtLensMiddleware(RequestDelegate next, JwtCaptureService capture)
    {
        _next = next;
        _capture = capture;
    }

    /// <summary>
    /// Processes the HTTP request, extracting and analyzing any JWT bearer token.
    /// </summary>
    public async Task InvokeAsync(HttpContext context)
    {
        if (!_capture.Activation.IsActive)
        {
            await _next(context);
            return;
        }

        var options = _capture.Options;

        if (options.EnableApi && TryGetApiRemainder(context.Request.Path, options, out var remainder))
        {
            await HandleApiAsync(context, remainder);
            return;
        }

        if (options.CaptureInboundTokens && JwtCaptureService.GetRequestEvent(context) is null)
        {
            var token = JwtDecoder.ExtractBearerToken(context.Request.Headers.Authorization.ToString());

            if (token is not null)
            {
                var captured = _capture.Capture(
                    token,
                    TokenDirection.Inbound,
                    JwtCaptureService.BuildRequestUri(context.Request),
                    context.Request.Method);

                JwtCaptureService.SetRequestEvent(context, captured);
            }
        }

        await _next(context);
    }

    private static bool TryGetApiRemainder(PathString path, JwtLensOptions options, out PathString remainder)
    {
        var basePath = new PathString("/" + options.ApiPath.Trim('/') + "/api/tokens");
        return path.StartsWithSegments(basePath, StringComparison.OrdinalIgnoreCase, out remainder);
    }

    private async Task HandleApiAsync(HttpContext context, PathString remainder)
    {
        if (!HttpMethods.IsGet(context.Request.Method))
        {
            context.Response.StatusCode = StatusCodes.Status405MethodNotAllowed;
            context.Response.Headers.Allow = HttpMethods.Get;
            return;
        }

        context.Response.Headers.CacheControl = "no-store";

        var id = remainder.Value?.Trim('/');
        if (string.IsNullOrEmpty(id))
        {
            await context.Response.WriteAsJsonAsync(_capture.Store.GetAll(), JsonOptions);
            return;
        }

        var captured = Guid.TryParse(id, out var guid) ? _capture.Store.GetById(guid) : null;
        if (captured is null)
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }

        await context.Response.WriteAsJsonAsync(captured, JsonOptions);
    }
}

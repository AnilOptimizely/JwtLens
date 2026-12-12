using JwtLens.Analysis;
using JwtLens.Models;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;

namespace JwtLens.Authentication;

/// <summary>
/// Records <c>JwtBearer</c> rejections on the request's captured event.
/// </summary>
internal sealed class JwtBearerRejectionRecorder
{
    private static readonly object TokenKey = new();
    private static readonly object RecordedKey = new();

    private readonly JwtCaptureService _capture;

    public JwtBearerRejectionRecorder(JwtCaptureService capture)
    {
        _capture = capture;
    }

    private bool IsEnabled => _capture.Activation.IsActive && _capture.Options.ExplainRejections;

    public void OnMessageReceived(MessageReceivedContext context)
    {
        if (IsEnabled && !string.IsNullOrEmpty(context.Token))
            context.HttpContext.Items[TokenKey] = context.Token;
    }

    public void OnAuthenticationFailed(AuthenticationFailedContext context) =>
        Record(context.HttpContext, context.Scheme.Name, context.Options, context.Exception);

    public void OnChallenge(JwtBearerChallengeContext context)
    {
        if (context.AuthenticateFailure is not null)
        {
            Record(context.HttpContext, context.Scheme.Name, context.Options, context.AuthenticateFailure);
        }
        else if (GetToken(context.HttpContext) is null)
        {
            Record(context.HttpContext, context.Scheme.Name, context.Options, exception: null);
        }
    }

    private void Record(HttpContext httpContext, string scheme, JwtBearerOptions options, Exception? exception)
    {
        if (!IsEnabled || httpContext.Items.ContainsKey(RecordedKey))
            return;

        httpContext.Items[RecordedKey] = true;

        try
        {
            var token = GetToken(httpContext);
            var decoded = token is null ? null : JwtDecoder.Decode(token);

            var rejection = JwtRejectionExplainer.Explain(
                scheme,
                exception,
                tokenPresent: token is not null,
                JwtRejectionExplainer.ReadToken(decoded),
                JwtRejectionExplainer.ReadSettings(options));

            var existing = JwtCaptureService.GetRequestEvent(httpContext);
            if (existing is not null)
            {
                existing.Rejection = rejection;
                return;
            }

            var requestUri = JwtCaptureService.BuildRequestUri(httpContext.Request);
            var captured = token is null
                ? _capture.CaptureWithoutToken(requestUri, httpContext.Request.Method, rejection)
                : _capture.Capture(token, TokenDirection.Inbound, requestUri, httpContext.Request.Method, rejection);

            JwtCaptureService.SetRequestEvent(httpContext, captured);
        }
        catch
        {
            // Diagnostics must never change the authentication outcome.
        }
    }

    private static string? GetToken(HttpContext httpContext) =>
        httpContext.Items.TryGetValue(TokenKey, out var value) && value is string token
            ? token
            : JwtDecoder.ExtractBearerToken(httpContext.Request.Headers.Authorization.ToString());
}

/// <summary>
/// Chains JwtLens rejection recording onto every <c>JwtBearer</c> scheme's existing events.
/// Existing handlers still run. Apps that set <see cref="Microsoft.AspNetCore.Authentication.AuthenticationSchemeOptions.EventsType"/>
/// or override the virtual <see cref="JwtBearerEvents"/> methods bypass these delegates.
/// </summary>
internal sealed class JwtLensBearerPostConfigureOptions : IPostConfigureOptions<JwtBearerOptions>
{
    private readonly JwtBearerRejectionRecorder _recorder;

    public JwtLensBearerPostConfigureOptions(JwtBearerRejectionRecorder recorder)
    {
        _recorder = recorder;
    }

    public void PostConfigure(string? name, JwtBearerOptions options)
    {
        options.Events ??= new JwtBearerEvents();
        var events = options.Events;

        var onMessageReceived = events.OnMessageReceived;
        events.OnMessageReceived = async context =>
        {
            await onMessageReceived(context);
            _recorder.OnMessageReceived(context);
        };

        var onAuthenticationFailed = events.OnAuthenticationFailed;
        events.OnAuthenticationFailed = context =>
        {
            _recorder.OnAuthenticationFailed(context);
            return onAuthenticationFailed(context);
        };

        var onChallenge = events.OnChallenge;
        events.OnChallenge = context =>
        {
            _recorder.OnChallenge(context);
            return onChallenge(context);
        };
    }
}

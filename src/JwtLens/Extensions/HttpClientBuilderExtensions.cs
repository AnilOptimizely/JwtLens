using JwtLens.Interceptors;
using Microsoft.Extensions.DependencyInjection;

namespace JwtLens.Extensions;

/// <summary>
/// Extension methods for adding JwtLens to <see cref="IHttpClientBuilder"/>.
/// </summary>
public static class HttpClientBuilderExtensions
{
    /// <summary>
    /// Captures bearer tokens sent by this client. Unlike
    /// <c>AddHttpMessageHandler&lt;JwtLensDelegatingHandler&gt;()</c>, this is safe when JwtLens was not
    /// registered (for example outside the allowed environments): the client then gets a pass-through handler.
    /// </summary>
    /// <param name="builder">The HTTP client builder.</param>
    public static IHttpClientBuilder AddJwtLensHandler(this IHttpClientBuilder builder) =>
        builder.AddHttpMessageHandler(sp =>
            sp.GetService<JwtCaptureService>() is { } capture
                ? new JwtLensDelegatingHandler(capture)
                : new PassThroughHandler());

    private sealed class PassThroughHandler : DelegatingHandler;
}

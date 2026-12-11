using JwtLens.Middleware;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;

namespace JwtLens.Extensions;

/// <summary>
/// Extension methods for registering JwtLens middleware in the ASP.NET Core pipeline.
/// </summary>
public static class ApplicationBuilderExtensions
{
    /// <summary>
    /// Adds the JwtLens middleware to the request pipeline.
    /// This middleware inspects inbound requests for JWT bearer tokens and serves the read-only
    /// token API. It is not added when JwtLens is not registered or the environment is not allowed.
    /// </summary>
    /// <param name="app">The application builder.</param>
    public static IApplicationBuilder UseJwtLens(this IApplicationBuilder app)
    {
        var activation = app.ApplicationServices.GetService<JwtLensActivation>();
        if (activation is null || !activation.IsEnvironmentAllowed)
        {
            return app;
        }

        return app.UseMiddleware<JwtLensMiddleware>();
    }
}

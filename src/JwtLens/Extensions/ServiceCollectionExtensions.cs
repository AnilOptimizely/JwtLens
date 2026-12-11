using JwtLens.Analysis;
using JwtLens.Authentication;
using JwtLens.Configuration;
using JwtLens.Interceptors;
using JwtLens.Storage;
using Lens.Abstractions;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

namespace JwtLens.Extensions;

/// <summary>
/// Extension methods for registering JwtLens services in the DI container.
/// </summary>
public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Adds JwtLens services to the service collection.
    /// JwtLens stays inert unless the hosting environment is allowed by
    /// <see cref="JwtLensOptions.AllowedEnvironments"/> (default: <c>Development</c> only).
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">Optional callback to configure <see cref="JwtLensOptions"/>.</param>
    public static IServiceCollection AddJwtLens(
        this IServiceCollection services,
        Action<JwtLensOptions>? configure = null)
    {
        services.AddOptions<JwtLensOptions>();

        if (configure is not null)
            services.Configure(configure);

        services.TryAddSingleton<IRedactor>(new DefaultRedactor());
        services.TryAddSingleton<JwtLensActivation>();
        services.TryAddSingleton<IJwtEventStore, InMemoryJwtEventStore>();
        services.TryAddSingleton(sp => new ClaimDiffTracker(sp.GetRequiredService<IOptionsMonitor<JwtLensOptions>>()));
        services.TryAddSingleton<JwtCaptureService>();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<ILensDiagnosticsContributor, JwtLensDiagnosticsContributor>());
        services.TryAddTransient<JwtLensDelegatingHandler>();
        services.TryAddSingleton<JwtBearerRejectionRecorder>();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IPostConfigureOptions<JwtBearerOptions>, JwtLensBearerPostConfigureOptions>());

        return services;
    }

    /// <summary>
    /// Adds JwtLens services only if <paramref name="environment"/> is allowed by
    /// <see cref="JwtLensOptions.AllowedEnvironments"/>. When the list is empty, only <c>Development</c>
    /// is allowed; add <c>"*"</c> to allow every environment. Otherwise nothing is registered.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="environment">The current hosting environment.</param>
    /// <param name="configure">Optional callback to configure <see cref="JwtLensOptions"/>.</param>
    public static IServiceCollection AddJwtLens(
        this IServiceCollection services,
        IHostEnvironment environment,
        Action<JwtLensOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(environment);

        var tempOptions = new JwtLensOptions();
        configure?.Invoke(tempOptions);

        if (!JwtLensActivation.IsAllowed(environment.EnvironmentName, tempOptions.AllowedEnvironments))
            return services;

        services.Replace(ServiceDescriptor.Singleton(sp =>
            new JwtLensActivation(sp.GetRequiredService<IOptionsMonitor<JwtLensOptions>>(), environment)));

        return services.AddJwtLens(configure);
    }
}

using JwtLens.Configuration;
using Lens.Abstractions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

namespace JwtLens;

/// <summary>
/// Decides whether JwtLens is active, combining <see cref="JwtLensOptions.IsEnabled"/> with the
/// environment allow-list. Every capture point, the token API, and the diagnostics contributor check it.
/// </summary>
public sealed class JwtLensActivation
{
    /// <summary>Wildcard entry for <see cref="JwtLensOptions.AllowedEnvironments"/> that allows every environment.</summary>
    public const string AllEnvironments = "*";

    private readonly IOptionsMonitor<JwtLensOptions> _optionsMonitor;
    private readonly string _environmentName;

    /// <summary>
    /// Initializes a new instance of <see cref="JwtLensActivation"/>.
    /// </summary>
    /// <param name="optionsMonitor">JwtLens options.</param>
    /// <param name="environment">
    /// The hosting environment. When unavailable, the <c>DOTNET_ENVIRONMENT</c> and
    /// <c>ASPNETCORE_ENVIRONMENT</c> variables are used, falling back to <c>Production</c>.
    /// </param>
    public JwtLensActivation(IOptionsMonitor<JwtLensOptions> optionsMonitor, IHostEnvironment? environment = null)
    {
        _optionsMonitor = optionsMonitor;
        _environmentName = environment?.EnvironmentName
            ?? Environment.GetEnvironmentVariable("DOTNET_ENVIRONMENT")
            ?? Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT")
            ?? Environments.Production;
    }

    /// <summary>The environment name used for the allow-list check.</summary>
    public string EnvironmentName => _environmentName;

    /// <summary>Whether the current environment is in the allow-list.</summary>
    public bool IsEnvironmentAllowed => IsAllowed(_environmentName, _optionsMonitor.CurrentValue.AllowedEnvironments);

    /// <summary>Whether JwtLens is enabled and allowed in the current environment.</summary>
    public bool IsActive => _optionsMonitor.CurrentValue.IsEnabled && IsEnvironmentAllowed;

    /// <summary>
    /// Returns whether <paramref name="environmentName"/> is allowed by <paramref name="allowedEnvironments"/>.
    /// An empty list falls back to <see cref="EnvironmentGuard.DefaultAllowedEnvironments"/>;
    /// <see cref="AllEnvironments"/> allows everything.
    /// </summary>
    public static bool IsAllowed(string environmentName, IReadOnlyList<string>? allowedEnvironments)
    {
        var allowed = allowedEnvironments is { Count: > 0 }
            ? allowedEnvironments
            : EnvironmentGuard.DefaultAllowedEnvironments;

        foreach (var env in allowed)
        {
            if (env == AllEnvironments ||
                string.Equals(env, environmentName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}

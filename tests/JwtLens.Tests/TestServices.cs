using JwtLens.Analysis;
using JwtLens.Configuration;
using JwtLens.Storage;
using Lens.Abstractions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Moq;

namespace JwtLens.Tests;

internal static class TestServices
{
    public static IOptionsMonitor<JwtLensOptions> Monitor(JwtLensOptions options)
    {
        var monitor = new Mock<IOptionsMonitor<JwtLensOptions>>();
        monitor.Setup(m => m.CurrentValue).Returns(options);
        return monitor.Object;
    }

    public static IHostEnvironment Environment(string name)
    {
        var environment = new Mock<IHostEnvironment>();
        environment.Setup(e => e.EnvironmentName).Returns(name);
        return environment.Object;
    }

    public static JwtCaptureService CaptureService(
        JwtLensOptions? options = null,
        string environmentName = "Development",
        InMemoryJwtEventStore? store = null)
    {
        options ??= new JwtLensOptions();
        var monitor = Monitor(options);
        store ??= new InMemoryJwtEventStore(monitor);

        return new JwtCaptureService(
            store,
            monitor,
            new ClaimDiffTracker(monitor),
            new DefaultRedactor(options.SensitiveClaimNames),
            new JwtLensActivation(monitor, Environment(environmentName)));
    }
}

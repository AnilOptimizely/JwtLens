using System.Text.Json;
using JwtLens.Analysis;
using JwtLens.Configuration;
using JwtLens.Extensions;
using JwtLens.Middleware;
using JwtLens.Models;
using JwtLens.Redaction;
using JwtLens.Storage;
using Lens.Abstractions;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

namespace JwtLens.Tests;

public sealed class SafeDefaultsTests
{
    [Theory]
    [InlineData("Development", null, true)]
    [InlineData("Production", null, false)]
    [InlineData("Staging", null, false)]
    [InlineData("Production", new[] { "*" }, true)]
    [InlineData("Staging", new[] { "Development", "staging" }, true)]
    [InlineData("Development", new[] { "Staging" }, false)]
    public void IsAllowed_DefaultsToDevelopmentOnly(string environment, string[]? allowed, bool expected)
    {
        Assert.Equal(expected, JwtLensActivation.IsAllowed(environment, allowed ?? []));
    }

    [Fact]
    public void AddJwtLens_WithProductionEnvironmentAndNoConfig_RegistersNothing()
    {
        var services = new ServiceCollection();

        services.AddJwtLens(TestServices.Environment("Production"));

        var provider = services.BuildServiceProvider();
        Assert.Null(provider.GetService<IJwtEventStore>());
        Assert.Null(provider.GetService<JwtLensActivation>());
        Assert.Empty(provider.GetServices<ILensDiagnosticsContributor>());
        Assert.DoesNotContain(services, d => d.ImplementationType?.Namespace?.StartsWith("JwtLens") == true);
    }

    [Fact]
    public void AddJwtLens_WithWildcard_RegistersInProduction()
    {
        var services = new ServiceCollection();

        services.AddJwtLens(TestServices.Environment("Production"), o => o.AllowedEnvironments = ["*"]);

        var provider = services.BuildServiceProvider();
        Assert.True(provider.GetRequiredService<JwtLensActivation>().IsActive);
    }

    [Fact]
    public void AddJwtLens_WithoutEnvironment_IsInertOutsideDevelopment()
    {
        var services = new ServiceCollection();
        services.AddSingleton(TestServices.Environment("Production"));

        services.AddJwtLens();

        var provider = services.BuildServiceProvider();
        Assert.False(provider.GetRequiredService<JwtLensActivation>().IsActive);
        Assert.Null(provider.GetRequiredService<ILensDiagnosticsContributor>().GetLatestSnapshot());
    }

    [Fact]
    public void AddJwtLens_CalledTwice_DoesNotDuplicateRegistrations()
    {
        var services = new ServiceCollection();

        services.AddJwtLens();
        services.AddJwtLens();

        var provider = services.BuildServiceProvider();
        Assert.Single(provider.GetServices<ILensDiagnosticsContributor>());
        Assert.Single(provider.GetServices<IPostConfigureOptions<JwtBearerOptions>>());
    }

    [Fact]
    public async Task AddJwtLensHandler_WhenNotRegistered_PassesThrough()
    {
        var services = new ServiceCollection();
        services.AddJwtLens(TestServices.Environment("Production"));
        services.AddHttpClient("outbound")
            .AddJwtLensHandler()
            .ConfigurePrimaryHttpMessageHandler(() => new StubHandler());

        var client = services.BuildServiceProvider().GetRequiredService<IHttpClientFactory>().CreateClient("outbound");
        var response = await client.GetAsync("https://api.test/");

        Assert.True(response.IsSuccessStatusCode);
    }

    [Fact]
    public async Task AddJwtLensHandler_WhenRegistered_Captures()
    {
        var services = new ServiceCollection();
        services.AddJwtLens(TestServices.Environment("Development"));
        services.AddHttpClient("outbound")
            .AddJwtLensHandler()
            .ConfigurePrimaryHttpMessageHandler(() => new StubHandler());

        var provider = services.BuildServiceProvider();
        var client = provider.GetRequiredService<IHttpClientFactory>().CreateClient("outbound");
        client.DefaultRequestHeaders.Authorization = new("Bearer", TestJwtHelper.CreateToken());
        await client.GetAsync("https://api.test/");

        Assert.Equal(1, provider.GetRequiredService<IJwtEventStore>().Count);
    }

    private sealed class StubHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK));
    }

    [Fact]
    public void CapturedEvent_NeverContainsRawTokenSignatureOrSubject()
    {
        var capture = TestServices.CaptureService();
        var token = TestJwtHelper.CreateToken();
        var signature = token.Split('.')[2];

        var captured = capture.Capture(token, TokenDirection.Inbound, "https://api.test/x", "GET");
        var json = JsonSerializer.Serialize(captured, JwtLensMiddleware.JsonOptions);

        Assert.DoesNotContain(token, json);
        Assert.DoesNotContain(signature, json);
        Assert.DoesNotContain("user123", json);
        Assert.StartsWith("sha256:", captured.SignatureHash);
        Assert.Equal("[REDACTED]", captured.Payload["name"]);
    }

    [Fact]
    public void ProtectSubject_IsStableAndDistinct()
    {
        var first = TokenProtector.ProtectSubject("user123");

        Assert.Equal(first, TokenProtector.ProtectSubject("user123"));
        Assert.NotEqual(first, TokenProtector.ProtectSubject("user456"));
        Assert.DoesNotContain("user123", first);
        Assert.Null(TokenProtector.ProtectSubject(null));
    }

    [Fact]
    public void HashSignature_UnsignedToken_ReturnsNull()
    {
        Assert.Null(TokenProtector.HashSignature(TestJwtHelper.CreateToken(includeSignature: false)));
    }

    [Theory]
    [InlineData("https://api.test/a?code=xyz&state=1#frag", "https://api.test/a?code=[REDACTED]&state=1#frag")]
    [InlineData("https://api.test/a?Access_Token=xyz", "https://api.test/a?Access_Token=[REDACTED]")]
    [InlineData("https://u:p@api.test/a?page=2", "https://api.test/a?page=2")]
    [InlineData("https://api.test/a?flag&token=t", "https://api.test/a?flag&token=[REDACTED]")]
    [InlineData("https://api.test/a", "https://api.test/a")]
    public void UriRedactor_RedactsSensitiveQueryValues(string input, string expected)
    {
        Assert.Equal(expected, UriRedactor.Redact(input, new JwtLensOptions().SensitiveQueryKeys));
    }

    [Fact]
    public void ClaimDiffTracker_EvictsLeastRecentlyUsedSubject()
    {
        var tracker = new ClaimDiffTracker(capacity: 2);
        var payload = new Dictionary<string, string> { ["scope"] = "read" };

        tracker.TrackAndDiff("a", payload);
        tracker.TrackAndDiff("b", payload);
        tracker.TrackAndDiff("a", payload);
        tracker.TrackAndDiff("c", payload);

        Assert.Equal(2, tracker.Count);
        Assert.Empty(tracker.TrackAndDiff("b", new Dictionary<string, string> { ["scope"] = "write" }));
        Assert.NotEmpty(tracker.TrackAndDiff("c", new Dictionary<string, string> { ["scope"] = "write" }));
    }

    [Fact]
    public void ClaimDiffTracker_FollowsMaxStoredEvents()
    {
        var tracker = new ClaimDiffTracker(TestServices.Monitor(new JwtLensOptions { MaxStoredEvents = 3 }));

        for (var i = 0; i < 10; i++)
            tracker.TrackAndDiff($"user{i}", new Dictionary<string, string>());

        Assert.Equal(3, tracker.Count);
    }
}

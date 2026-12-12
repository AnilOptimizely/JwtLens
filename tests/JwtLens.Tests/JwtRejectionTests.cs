using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using JwtLens.Authentication;
using JwtLens.Configuration;
using JwtLens.Extensions;
using JwtLens.Middleware;
using JwtLens.Models;
using JwtLens.Storage;
using Lens.Abstractions;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace JwtLens.Tests;

public sealed class JwtRejectionTests
{
    private const string Issuer = "https://issuer.test";
    private const string Audience = "api://test";

    private static readonly SymmetricSecurityKey SigningKey =
        new(Encoding.UTF8.GetBytes("jwtlens-test-signing-key-0123456789abcdef")) { KeyId = "test-key" };

    private static string CreateToken(
        string issuer = Issuer,
        string audience = Audience,
        DateTime? expires = null,
        SecurityKey? key = null)
    {
        var exp = expires ?? DateTime.UtcNow.AddHours(1);
        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = issuer,
            Audience = audience,
            Subject = new ClaimsIdentity([new Claim("sub", "alice")]),
            IssuedAt = exp.AddHours(-2),
            NotBefore = exp.AddHours(-2),
            Expires = exp,
            SigningCredentials = new SigningCredentials(key ?? SigningKey, SecurityAlgorithms.HmacSha256)
        });
    }

    private sealed class TestApp : IAsyncDisposable
    {
        public required IHost Host { get; init; }
        public int UserFailedHandlerCalls { get; set; }
        public HttpClient Client => Host.GetTestClient();
        public IJwtEventStore Store => Host.Services.GetRequiredService<IJwtEventStore>();
        public ValueTask DisposeAsync()
        {
            Host.Dispose();
            return ValueTask.CompletedTask;
        }
    }

    private static async Task<TestApp> StartAsync(string environment = "Development", Action<JwtLensOptions>? configure = null)
    {
        TestApp? app = null;
        var host = await new HostBuilder()
            .UseEnvironment(environment)
            .ConfigureWebHost(web =>
            {
                web.UseTestServer();
                web.ConfigureServices(services =>
                {
                    services.AddJwtLens(configure);
                    services.AddRouting();
                    services.AddAuthorization();
                    services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
                        .AddJwtBearer(o =>
                        {
                            o.TokenValidationParameters = new TokenValidationParameters
                            {
                                ValidIssuer = Issuer,
                                ValidAudience = Audience,
                                IssuerSigningKey = SigningKey,
                                ClockSkew = TimeSpan.Zero
                            };
                            o.Events = new JwtBearerEvents
                            {
                                OnAuthenticationFailed = _ =>
                                {
                                    app!.UserFailedHandlerCalls++;
                                    return Task.CompletedTask;
                                }
                            };
                        });
                });
                web.Configure(a =>
                {
                    a.UseJwtLens();
                    a.UseRouting();
                    a.UseAuthentication();
                    a.UseAuthorization();
                    a.UseEndpoints(e => e.MapGet("/secure", () => "ok").RequireAuthorization());
                });
            })
            .StartAsync();

        app = new TestApp { Host = host };
        return app;
    }

    private static async Task<HttpResponseMessage> CallAsync(TestApp app, string? token, string path = "/secure")
    {
        var request = new HttpRequestMessage(HttpMethod.Get, path);
        if (token is not null)
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return await app.Client.SendAsync(request);
    }

    [Fact]
    public async Task ExpiredToken_IsExplained()
    {
        await using var app = await StartAsync();

        var response = await CallAsync(app, CreateToken(expires: DateTime.UtcNow.AddMinutes(-10)));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        var captured = Assert.Single(app.Store.GetAll());
        Assert.Equal(JwtRejectionReason.Expired, captured.Rejection!.Reason);
        Assert.Contains("expired", captured.Rejection.Explanation);
        Assert.Equal("Bearer", captured.Rejection.Scheme);
        Assert.StartsWith("IDX", captured.Rejection.ErrorCode);
        Assert.Equal(1, app.UserFailedHandlerCalls);
    }

    [Fact]
    public async Task WrongAudience_ExplainsExpectedAndActual()
    {
        await using var app = await StartAsync();

        await CallAsync(app, CreateToken(audience: "api://other"));

        var rejection = Assert.Single(app.Store.GetAll()).Rejection!;
        Assert.Equal(JwtRejectionReason.InvalidAudience, rejection.Reason);
        Assert.Contains("api://other", rejection.Explanation);
        Assert.Contains(Audience, rejection.Explanation);
        Assert.Equal([Audience], rejection.Expected!.ValidAudiences);
        Assert.Equal(["api://other"], rejection.Token!.Audiences);
    }

    [Fact]
    public async Task WrongIssuer_ExplainsExpectedAndActual()
    {
        await using var app = await StartAsync();

        await CallAsync(app, CreateToken(issuer: "https://evil.test"));

        var rejection = Assert.Single(app.Store.GetAll()).Rejection!;
        Assert.Equal(JwtRejectionReason.InvalidIssuer, rejection.Reason);
        Assert.Contains("https://evil.test", rejection.Explanation);
        Assert.Contains(Issuer, rejection.Explanation);
    }

    [Fact]
    public async Task UnknownSigningKey_ExplainsKeyIds_WithoutKeyMaterial()
    {
        await using var app = await StartAsync();
        var otherKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes("another-signing-key-0123456789abcdefgh")) { KeyId = "rotated-key" };

        await CallAsync(app, CreateToken(key: otherKey));

        var captured = Assert.Single(app.Store.GetAll());
        var rejection = captured.Rejection!;
        Assert.Equal(JwtRejectionReason.SignatureKeyNotFound, rejection.Reason);
        Assert.Contains("rotated-key", rejection.Explanation);
        Assert.Contains("test-key", rejection.Explanation);
        Assert.Equal(["test-key"], rejection.Expected!.ConfiguredKeyIds);

        var json = JsonSerializer.Serialize(captured, JwtLensMiddleware.JsonOptions);
        Assert.DoesNotContain(Convert.ToBase64String(SigningKey.Key), json);
        Assert.DoesNotContain("alice", json);
    }

    [Fact]
    public async Task MissingToken_IsRecordedAsNoToken()
    {
        await using var app = await StartAsync();

        await CallAsync(app, token: null);

        var captured = Assert.Single(app.Store.GetAll());
        Assert.Equal(JwtRejectionReason.NoToken, captured.Rejection!.Reason);
        Assert.False(captured.DecodedSuccessfully);
    }

    [Fact]
    public async Task ValidToken_HasNoRejection()
    {
        await using var app = await StartAsync();

        var response = await CallAsync(app, CreateToken());

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Null(Assert.Single(app.Store.GetAll()).Rejection);
    }

    [Fact]
    public async Task ExplainRejectionsDisabled_StillCallsUserHandler()
    {
        await using var app = await StartAsync(configure: o => o.ExplainRejections = false);

        await CallAsync(app, CreateToken(expires: DateTime.UtcNow.AddMinutes(-10)));

        Assert.Null(Assert.Single(app.Store.GetAll()).Rejection);
        Assert.Equal(1, app.UserFailedHandlerCalls);
    }

    [Fact]
    public async Task InProduction_RecordsNothing_AndUserHandlerStillRuns()
    {
        await using var app = await StartAsync("Production");

        var response = await CallAsync(app, CreateToken(expires: DateTime.UtcNow.AddMinutes(-10)));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(0, app.Store.Count);
        Assert.Equal(1, app.UserFailedHandlerCalls);
        Assert.Equal(HttpStatusCode.NotFound, (await CallAsync(app, null, "/_jwtlens/api/tokens")).StatusCode);
    }

    [Fact]
    public async Task Contributor_ExposesLatestRejection()
    {
        await using var app = await StartAsync();

        await CallAsync(app, CreateToken(audience: "api://other"));

        var snapshot = app.Host.Services.GetRequiredService<ILensDiagnosticsContributor>().GetLatestSnapshot()!;
        Assert.Equal("1", snapshot.Data["RejectedTokens"]);
        Assert.Equal("InvalidAudience", snapshot.Data["LatestRejectionReason"]);
        Assert.Contains("api://other", snapshot.Data["LatestRejectionExplanation"]);
        Assert.Equal(Issuer, snapshot.Data["LatestTokenIssuer"]);
        Assert.StartsWith("sub_", snapshot.Data["LatestTokenSubject"]);
    }

    [Fact]
    public async Task Api_ListsAndGetsTokens()
    {
        await using var app = await StartAsync();
        await CallAsync(app, CreateToken(audience: "api://other"));
        var id = app.Store.GetAll()[0].Id;

        var list = await CallAsync(app, null, "/_jwtlens/api/tokens");
        Assert.Equal(HttpStatusCode.OK, list.StatusCode);
        Assert.Equal("no-store", list.Headers.CacheControl?.ToString());
        var body = await list.Content.ReadAsStringAsync();
        Assert.Contains(id.ToString(), body);
        Assert.Contains("\"InvalidAudience\"", body);

        Assert.Equal(HttpStatusCode.OK, (await CallAsync(app, null, $"/_jwtlens/api/tokens/{id}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await CallAsync(app, null, $"/_jwtlens/api/tokens/{Guid.NewGuid()}")).StatusCode);
        Assert.Equal(1, app.Store.Count);

        var post = await app.Client.PostAsync("/_jwtlens/api/tokens", null);
        Assert.Equal(HttpStatusCode.MethodNotAllowed, post.StatusCode);
    }

    [Fact]
    public async Task Api_Disabled_FallsThrough()
    {
        await using var app = await StartAsync(configure: o => o.EnableApi = false);

        Assert.Equal(HttpStatusCode.NotFound, (await CallAsync(app, null, "/_jwtlens/api/tokens")).StatusCode);
    }

    [Fact]
    public void Explain_UnwrapsAggregateException()
    {
        var exception = new AggregateException(new InvalidOperationException("x"), new SecurityTokenInvalidAudienceException("IDX10214: bad"));

        var rejection = JwtRejectionExplainer.Explain("Bearer", exception, true, new JwtTokenFacts(), new JwtValidationSettings());

        Assert.Equal(JwtRejectionReason.InvalidAudience, rejection.Reason);
        Assert.Equal("IDX10214", rejection.ErrorCode);
        Assert.Contains("no audience is configured", rejection.Explanation);
    }
}

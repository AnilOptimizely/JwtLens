using Xunit;
using System.Net;
using System.Net.Http.Headers;
using JwtLens.Configuration;
using JwtLens.Interceptors;
using JwtLens.Storage;

namespace JwtLens.Tests;

public sealed class JwtLensDelegatingHandlerTests
{
    private sealed class FakeInnerHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        }
    }

    private static (JwtLensDelegatingHandler handler, InMemoryJwtEventStore store) CreateHandler(
        JwtLensOptions? options = null,
        string environmentName = "Development")
    {
        options ??= new JwtLensOptions();
        var store = new InMemoryJwtEventStore(TestServices.Monitor(options));
        var capture = TestServices.CaptureService(options, environmentName, store);

        var handler = new JwtLensDelegatingHandler(capture)
        {
            InnerHandler = new FakeInnerHandler()
        };

        return (handler, store);
    }

    [Fact]
    public async Task SendAsync_WithBearerToken_CapturesEvent()
    {
        var (handler, store) = CreateHandler();
        var client = new HttpClient(handler);

        var token = TestJwtHelper.CreateToken();
        var request = new HttpRequestMessage(HttpMethod.Get, "https://api.example.com/data");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

        await client.SendAsync(request);

        Assert.Equal(1, store.Count);
        var captured = store.GetAll()[0];
        Assert.Equal(Models.TokenDirection.Outbound, captured.Direction);
        Assert.True(captured.DecodedSuccessfully);
    }

    [Fact]
    public async Task SendAsync_WithoutBearerToken_DoesNotCapture()
    {
        var (handler, store) = CreateHandler();
        var client = new HttpClient(handler);

        var request = new HttpRequestMessage(HttpMethod.Get, "https://api.example.com/data");
        await client.SendAsync(request);

        Assert.Equal(0, store.Count);
    }

    [Fact]
    public async Task SendAsync_WhenDisabled_DoesNotCapture()
    {
        var options = new JwtLensOptions { IsEnabled = false };
        var (handler, store) = CreateHandler(options);
        var client = new HttpClient(handler);

        var token = TestJwtHelper.CreateToken();
        var request = new HttpRequestMessage(HttpMethod.Get, "https://api.example.com/data");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

        await client.SendAsync(request);

        Assert.Equal(0, store.Count);
    }

    [Fact]
    public async Task SendAsync_WhenCaptureOutboundDisabled_DoesNotCapture()
    {
        var options = new JwtLensOptions { CaptureOutboundTokens = false };
        var (handler, store) = CreateHandler(options);
        var client = new HttpClient(handler);

        var token = TestJwtHelper.CreateToken();
        var request = new HttpRequestMessage(HttpMethod.Get, "https://api.example.com/data");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

        await client.SendAsync(request);

        Assert.Equal(0, store.Count);
    }

    [Fact]
    public async Task SendAsync_WithExpiredToken_MarksAsExpired()
    {
        var (handler, store) = CreateHandler();
        var client = new HttpClient(handler);

        var token = TestJwtHelper.CreateExpiredToken(TimeSpan.FromMinutes(10));
        var request = new HttpRequestMessage(HttpMethod.Get, "https://api.example.com/data");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

        await client.SendAsync(request);

        var captured = store.GetAll()[0];
        Assert.True(captured.IsExpired);
    }

    [Fact]
    public async Task SendAsync_RedactsSensitiveClaims()
    {
        var (handler, store) = CreateHandler();
        var client = new HttpClient(handler);

        var payload = new Dictionary<string, object>
        {
            ["sub"] = "user123",
            ["email"] = "test@example.com",
            ["exp"] = DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeSeconds()
        };
        var token = TestJwtHelper.CreateToken(payload: payload);
        var request = new HttpRequestMessage(HttpMethod.Get, "https://api.example.com/data");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

        await client.SendAsync(request);

        var captured = store.GetAll()[0];
        Assert.Equal("[REDACTED]", captured.Payload["email"]);
        Assert.StartsWith("sub_", captured.Payload["sub"]);
        Assert.Equal(captured.Subject, captured.Payload["sub"]);
    }

    [Fact]
    public async Task SendAsync_InProductionByDefault_DoesNotCapture()
    {
        var (handler, store) = CreateHandler(environmentName: "Production");
        var client = new HttpClient(handler);

        var request = new HttpRequestMessage(HttpMethod.Get, "https://api.example.com/data");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", TestJwtHelper.CreateToken());

        await client.SendAsync(request);

        Assert.Equal(0, store.Count);
    }

    [Fact]
    public async Task SendAsync_RedactsSensitiveQueryValuesAndUserInfo()
    {
        var (handler, store) = CreateHandler();
        var client = new HttpClient(handler);

        var request = new HttpRequestMessage(HttpMethod.Get, "https://user:pass@api.example.com/data?access_token=abc&page=2");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", TestJwtHelper.CreateToken());

        await client.SendAsync(request);

        var uri = store.GetAll()[0].RequestUri!;
        Assert.DoesNotContain("abc", uri);
        Assert.DoesNotContain("pass", uri);
        Assert.Contains("access_token=[REDACTED]", uri);
        Assert.Contains("page=2", uri);
    }
}

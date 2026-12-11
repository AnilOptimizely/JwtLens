# JwtLens

JwtLens captures inbound and outbound JWT bearer tokens in ASP.NET Core apps and surfaces local diagnostics such as claims, expiry, algorithm warnings, and plain-language explanations of why JwtBearer rejected a token.

## Install

```shell
dotnet add package JwtLens
```

## Minimal setup

```csharp
using JwtLens.Extensions;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddJwtLens(builder.Environment);             // Development only by default
builder.Services.AddHttpClient("outbound").AddJwtLensHandler(); // optional outbound capture

var app = builder.Build();

app.UseJwtLens();          // before UseAuthentication
app.UseAuthentication();
app.UseAuthorization();

app.Run();
```

Then browse `GET /_jwtlens/api/tokens`.

- **Safe defaults:** JwtLens is active only in `Development`. Allow other environments with `AllowedEnvironments`, or every environment with `["*"]`.
- **No credentials stored:** raw tokens and signatures are never kept, and `sub` is pseudonymized. Personal claims and sensitive query values are redacted.
- **Rejection explainer:** when JwtBearer rejects a token, the event explains the expired, audience, issuer, or signing-key mismatch, without key material.

Upgrading from 0.2.x? See the [changelog](https://github.com/AnilOptimizely/JwtLens/blob/main/CHANGELOG.md). See the [Lens family architecture](https://github.com/AnilOptimizely/HttpLens/blob/main/docs/lens-family-architecture.md) for the shared package conventions.

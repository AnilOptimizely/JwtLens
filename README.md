# JwtLens

JwtLens captures inbound and outbound JWT bearer tokens in ASP.NET Core apps and surfaces local diagnostics such as claims, expiry, and algorithm warnings. It is part of the [Lens family for .NET](https://github.com/AnilOptimizely/HttpLens/blob/main/docs/lens-family-architecture.md).

## Install

```shell
dotnet add package JwtLens
```

## Minimal setup

```csharp
using JwtLens.Extensions;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddJwtLens(builder.Environment);

// Optional: capture tokens sent by outbound HttpClient calls (a pass-through where JwtLens is off).
builder.Services.AddHttpClient("outbound").AddJwtLensHandler();

var app = builder.Build();

app.UseJwtLens();
app.UseAuthentication();
app.UseAuthorization();

app.Run();
```

## Environments

JwtLens is a development tool, so it runs only in `Development` by default. In any other environment it captures nothing, serves no API, and reports nothing to the dashboard.

```csharp
// Development only (default)
builder.Services.AddJwtLens(builder.Environment);

// Also in Staging
builder.Services.AddJwtLens(builder.Environment, o => o.AllowedEnvironments = ["Development", "Staging"]);

// Everywhere: explicit opt-in, not recommended for Production
builder.Services.AddJwtLens(builder.Environment, o => o.AllowedEnvironments = ["*"]);
```

The environment overload registers nothing in a disallowed environment. The parameterless `AddJwtLens()` registers services, but they stay inert there.

## What is stored

JwtLens never stores credentials:

- **The raw token and its signature are never kept.** Each event holds the decoded header and payload plus `SignatureHash` (`sha256:...` of the signature).
- **`sub` is pseudonymized** as `sub_<hash>`. The hash is an HMAC with a key generated per process, so claim diffs work within a process but the value cannot be reversed.
- **Personal claims are redacted.** These include `email`, `name`, `upn`, and `oid`; see `SensitiveClaimNames`.
- **Request URIs lose their user info**, and the values of `SensitiveQueryKeys` (such as `access_token` and `code`) are replaced with `[REDACTED]`.
- **Events live in memory** and are capped at `MaxStoredEvents`. The claim-diff tracker is capped at the same size.

## Why was my token rejected?

When JwtBearer rejects a request, JwtLens adds a `Rejection` to the request's event. It contains the reason, a plain-language explanation, the IDX error code, the token's values, and the API's expected values (issuers, audiences, algorithms, key IDs, clock skew; never keys):

```json
"rejection": {
  "scheme": "Bearer",
  "reason": "InvalidAudience",
  "explanation": "The token's audience ('api://other') does not match: this API accepts 'api://orders'. Request the token for this API's audience (resource/scope), or add the audience to the accepted list.",
  "errorCode": "IDX10214"
}
```

Register `UseJwtLens()` before `UseAuthentication()` so the rejection is attached to the captured token. JwtLens chains onto each JwtBearer scheme's `Events` delegates, so your own handlers still run. Turn it off with `ExplainRejections = false`.

Limitations:

- Apps that set `EventsType`, or subclass `JwtBearerEvents` and override its methods, bypass the hook.
- Issuers and keys resolved from `Authority` metadata are not listed. The explanation names the authority instead.

## Viewing tokens

- `GET /_jwtlens/api/tokens` lists the captured events, and `GET /_jwtlens/api/tokens/{id}` returns one. Change the path with `ApiPath`, or turn the API off with `EnableApi = false`.
- The HttpLens dashboard shows the same redacted summary through `JwtLensDiagnosticsContributor`: counts, the latest token's issuer, audience, and expiry, and the latest rejection.

Upgrading from 0.2.x? See the [changelog](CHANGELOG.md) for breaking changes and migration notes.
## Repository layout

| Path | Purpose |
|---|---|
| `src/JwtLens` | The `JwtLens` NuGet package. |
| `tests/JwtLens.Tests` | Unit tests. |
| `samples/JwtLens.Sample` | Minimal app showing the `AddJwtLens`/`UseJwtLens` setup. |
| `docs/issues` | JwtLens design history. |

## Building

```shell
dotnet restore
dotnet build
dotnet test
```

The SDK is pinned to the .NET 11 band in `global.json`. Tests run on net10.0 and net11.0, so install the .NET 10 runtime as well.

## Dependencies and compatibility

- JwtLens targets net10.0 and net11.0. From 0.3.0, net8.0 and net9.0 are no longer supported (both reached end of support on 2026-11-10); stay on JwtLens 0.2.x for those frameworks.
- JwtLens depends on the shared [`HttpLens.Abstractions`](https://www.nuget.org/packages/HttpLens.Abstractions) package (namespace `Lens.Abstractions`), which lives in the [HttpLens repository](https://github.com/AnilOptimizely/HttpLens/tree/main/src/Lens.Abstractions).
- HttpLens owns the compatibility suite that verifies HttpLens and JwtLens work together in one app.
- Family-wide conventions (naming, versioning, shared contracts) are documented in the HttpLens repository: [architecture](https://github.com/AnilOptimizely/HttpLens/blob/main/docs/lens-family-architecture.md) and [package IDs](https://github.com/AnilOptimizely/HttpLens/blob/main/docs/package-id-decisions.md).

## Releasing

1. Update `<Version>` in `src/JwtLens/JwtLens.csproj` and add a `CHANGELOG.md` entry.
2. Push a matching tag, for example `v0.3.0`. The release workflow checks that the tag matches the version, runs the tests, and pushes only the JwtLens package to NuGet. It publishes with [NuGet Trusted Publishing](https://learn.microsoft.com/nuget/nuget-org/trusted-publishing): it needs a nuget.org trusted publishing policy for this repository and `release.yml`. No API key is stored.

## License

[MIT](LICENSE)

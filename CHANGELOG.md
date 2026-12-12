# Changelog

All notable changes to JwtLens are documented here. JwtLens uses [Semantic Versioning](https://semver.org/) independently of the other Lens packages.

## 0.3.0

Safe defaults release. This release contains **breaking changes**; read the migration notes before upgrading.

### Breaking changes

- **Targets .NET 10 and .NET 11.** JwtLens now targets `net10.0` and `net11.0`. Support for `net8.0` and `net9.0` was dropped because both reached end of support on 2026-11-10. Apps on those frameworks should stay on JwtLens 0.2.x.
- **Development only by default.** An empty `AllowedEnvironments` now means `Development` only (via `EnvironmentGuard.DefaultAllowedEnvironments`).
  - `AddJwtLens(environment, ...)` registers nothing in any other environment.
  - The parameterless `AddJwtLens()` registers services but stays inert at runtime: it reads `IHostEnvironment`, or `DOTNET_ENVIRONMENT`/`ASPNETCORE_ENVIRONMENT`, and defaults to Production. `UseJwtLens()` then adds no middleware.
  - Previously an empty list meant every environment, including Production.
- **Raw tokens are never stored.** `CapturedJwt.RawToken` was removed. Events keep the decoded header and payload plus `SignatureHash` (a SHA-256 of the signature), never the signature.
- **The subject is pseudonymized.** `CapturedJwt.Subject`, `Payload["sub"]`, and the dashboard's `LatestTokenSubject` now hold `sub_<hash>`. The hash is an HMAC with a random key generated per process: it is stable within a process, so claim diffs still work, but cannot be reversed or correlated across restarts.
- **More claims are redacted by default.** `SensitiveClaimNames` now also includes `name`, `given_name`, `family_name`, `preferred_username`, `upn`, `unique_name`, and `oid`.
- **Request URIs are redacted.** User info is dropped, and the values of `SensitiveQueryKeys` (for example `access_token`, `code`, `client_secret`) are replaced with `[REDACTED]`. This applies to both inbound and outbound URIs.
- **Constructor changes.** `JwtLensMiddleware` and `JwtLensDelegatingHandler` now take a `JwtCaptureService`. Resolve them from DI instead of constructing them.
- **New dependency.** JwtLens now references `Microsoft.AspNetCore.Authentication.JwtBearer`, which is needed for the rejection explainer.

### Added

- **Rejection explainer.** When JwtBearer rejects a request, JwtLens records why on the request's event in `CapturedJwt.Rejection`. The recorded fields are:
  - the reason (`Expired`, `InvalidAudience`, `InvalidIssuer`, `SignatureKeyNotFound`, `NoToken`, and others)
  - a plain-language explanation
  - the IDX error code
  - the token's issuer, audiences, expiry, and `kid`
  - the API's expected issuers, audiences, algorithms, key IDs, and clock skew

  Key material is never recorded. JwtLens chains its handlers onto every JwtBearer scheme's `Events`, so your own handlers still run. Turn it off with `ExplainRejections = false`.
- **Read-only token API.** `GET /_jwtlens/api/tokens` lists events and `GET /_jwtlens/api/tokens/{id}` returns one. Responses are sent with `Cache-Control: no-store`. Configure it with `EnableApi` and `ApiPath`. It is served only where JwtLens is active.
- **More dashboard data.** The diagnostics contributor adds `LatestTokenIssuer`, `LatestTokenAudience`, `LatestTokenExpiresAt`, `RejectedTokens`, `LatestRejectionReason`, `LatestRejectionExplanation`, and `LatestRejectionAt`. It returns no snapshot when JwtLens is inactive.
- `JwtLensActivation` exposes `IsActive` and `IsEnvironmentAllowed`.
- `IHttpClientBuilder.AddJwtLensHandler()` captures outbound tokens. It falls back to a pass-through handler when JwtLens is not registered. `AddHttpMessageHandler<JwtLensDelegatingHandler>()` throws in that case, because `AddJwtLens(environment)` now registers nothing outside the allowed environments.

### Fixed

- The claim-diff tracker was unbounded. It is now an LRU cache capped at `MaxStoredEvents`.
- `AddJwtLens()` no longer registers duplicate contributors or handlers when called more than once.
- Pinned `Microsoft.Bcl.Cryptography` 10.0.16 to avoid GHSA-jhxf-6qff-p2jg. The vulnerable version is pulled in transitively by `Microsoft.IdentityModel` 8.x.

### Migration from 0.2.x

1. **Using JwtLens outside Development** (for example in a shared test environment): list the environments, as in `AddJwtLens(builder.Environment, o => o.AllowedEnvironments = ["Development", "Staging"])`. To allow every environment, use `["*"]`. Avoid this in Production.
2. **Reading `RawToken`:** it is gone. Use `Header`, `Payload`, and `SignatureHash` instead.
3. **Matching on `Subject` or `Payload["sub"]`:** these are now pseudonymous hashes. Compare hashes within a process, or remove `sub` from your own logic.
4. **Exposing events with a custom endpoint** (for example `MapGet("/jwtlens/events", ...)`): switch to the built-in `/_jwtlens/api/tokens`.
5. **Unit tests that construct the middleware or handler:** build a `JwtCaptureService` (or use DI), and run the host in `Development`, for example with `HostBuilder.UseEnvironment("Development")`.
6. **Outbound clients that use `AddHttpMessageHandler<JwtLensDelegatingHandler>()`:** replace it with `AddJwtLensHandler()` so the client still resolves in environments where JwtLens is off.

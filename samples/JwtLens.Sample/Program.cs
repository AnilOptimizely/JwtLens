using JwtLens.Extensions;

var builder = WebApplication.CreateBuilder(args);

// JwtLens is active only in Development unless AllowedEnvironments says otherwise.
builder.Services.AddJwtLens(builder.Environment);
builder.Services.AddHttpClient("outbound").AddJwtLensHandler();

var app = builder.Build();

app.UseJwtLens();

app.MapGet("/", () => "JwtLens sample. Call /api/ping with an 'Authorization: Bearer <jwt>' header, then GET /_jwtlens/api/tokens.");
app.MapGet("/api/ping", () => Results.Ok(new { message = "pong" }));

app.Run();

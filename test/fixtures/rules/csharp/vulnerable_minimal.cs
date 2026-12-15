using System;
using System.Net.Http;
using System.Security.Authentication;
using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;
using Scriban;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddCors(options =>
{
    options.AddDefaultPolicy(policy =>
        // ruleid: relacel.csharp.cors-misconfiguration.any-origin-credentials
        policy.SetIsOriginAllowed(origin => true).AllowAnyHeader().AllowCredentials());
});

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(options =>
{
    options.TokenValidationParameters = new TokenValidationParameters
    {
        ValidateIssuer = true,
        // ruleid: relacel.csharp.jwt-misuse.weak-validation
        ValidateLifetime = false,
        // ruleid: relacel.csharp.hardcoded-credentials.literal-key-material
        IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes("my-super-secret-signing-key-0123456789")),
    };
});

builder.Services.AddHttpClient("legacy").ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler
{
    // ruleid: relacel.csharp.tls-verification-disabled.accept-any-certificate
    ServerCertificateCustomValidationCallback = (message, cert, chain, errors) => true,
    // ruleid: relacel.csharp.weak-crypto.legacy-tls-protocol
    SslProtocols = SslProtocols.Tls11,
});

var app = builder.Build();

app.MapGet("/hello", async (HttpContext context) =>
{
    // ruleid: relacel.csharp.xss.response-from-request
    await context.Response.WriteAsync("<h1>Hello " + context.Request.Query["name"] + "</h1>");
});

app.MapGet("/continue", (string returnTo) =>
    // ruleid: relacel.csharp.open-redirect.redirect-to-request
    Results.Redirect(returnTo));

app.MapPost("/render", (string template) =>
{
    // ruleid: relacel.csharp.template-injection.request-template
    var parsed = Template.Parse(template);
    return parsed.Render(new { user = "guest" });
});

app.Run();

using System;
using System.Net.Http;
using System.Security.Authentication;
using System.Text;
using System.Text.Encodings.Web;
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
        policy.WithOrigins("https://app.example.com").AllowAnyHeader().AllowCredentials());
});

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(options =>
{
    options.TokenValidationParameters = new TokenValidationParameters
    {
        ValidateIssuer = true,
        ValidateLifetime = true,
        IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(builder.Configuration["Jwt:Key"]!)),
    };
});

builder.Services.AddHttpClient("modern").ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler
{
    SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
});

var app = builder.Build();

var greeting = Template.Parse("<h1>Hello {{ name }}</h1>");

app.MapGet("/hello", async (HttpContext context) =>
{
    await context.Response.WriteAsync("<h1>Hello " + HtmlEncoder.Default.Encode(context.Request.Query["name"].ToString()) + "</h1>");
});

app.MapGet("/continue", (string returnTo) =>
    Results.LocalRedirect(returnTo));

app.MapPost("/render", (string name) =>
{
    return greeting.Render(new { name });
});

app.Run();

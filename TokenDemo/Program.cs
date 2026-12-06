using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using static OpenIddict.Abstractions.OpenIddictConstants;

var builder = WebApplication.CreateBuilder(args);

if (builder.Environment.IsDevelopment())
{
    builder.Services.AddAuthentication();

    // 本機練習用記憶體資料庫。每次啟動時，下面會重新註冊測試廠商。
    builder.Services.AddDbContext<TokenDbContext>(options =>
    {
        options.UseInMemoryDatabase("TokenDemo");
        options.UseOpenIddict();
    });

    builder.Services.AddOpenIddict()
        .AddCore(options => options.UseEntityFrameworkCore().UseDbContext<TokenDbContext>())
        .AddServer(options =>
        {
            // OpenIddict 接管這條路由，並驗證廠商的憑證、流程與 scope。
            options.SetTokenEndpointUris("connect/token");
            options.AllowClientCredentialsFlow();
            options.RegisterScopes("orders.read");
            options.SetAccessTokenLifetime(TimeSpan.FromMinutes(5));

            // 本機用臨時金鑰。保留 JWT 簽章，讓訂單 API 可透過公開金鑰驗證。
            options.AddEphemeralSigningKey();
            options.AddEphemeralEncryptionKey();
            options.DisableAccessTokenEncryption();

            // 只在上述 Development 區塊允許使用本機的 HTTP 啟動設定。
            options.UseAspNetCore().DisableTransportSecurityRequirement();

            options.AddEventHandler<OpenIddictServerEvents.HandleTokenRequestContext>(handler =>
                handler.UseInlineHandler(context =>
                {
                    // 執行到這裡時，OpenIddict 已驗證廠商。這裡只告訴它
                    // Token 代表誰、有何權限，以及要發給哪支 API。
                    var identity = new ClaimsIdentity("ClientCredentials");
                    identity.SetClaim(Claims.Subject, context.Request.ClientId);

                    var principal = new ClaimsPrincipal(identity);
                    principal.SetScopes(context.Request.GetScopes());
                    principal.SetResources("orders-api"); // 對應 JWT 的 aud。

                    // 把身分交回框架，由它簽發 Token 並組成 OAuth 回應。
                    context.SignIn(principal);
                    return default;
                }));
        });
}

var app = builder.Build();

app.MapGet("/", () => "Hello World!");

if (app.Environment.IsDevelopment())
{
    await using var scope = app.Services.CreateAsyncScope();
    var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();

    // client_id 像應用程式的帳號，client_secret 像密碼，這組只供本機練習。
    await applications.CreateAsync(new OpenIddictApplicationDescriptor
    {
        ClientId = "partner-app",
        ClientSecret = "local-demo-secret",
        ClientType = ClientTypes.Confidential,
        Permissions =
        {
            Permissions.Endpoints.Token,
            Permissions.GrantTypes.ClientCredentials,
            Permissions.Prefixes.Scope + "orders.read"
        }
    });

    // 讓 OpenIddict 有機會在 ASP.NET Core 的驗證流程中接收換 Token 請求。
    app.UseAuthentication();
}

app.Run();

sealed class TokenDbContext(DbContextOptions<TokenDbContext> options) : DbContext(options);

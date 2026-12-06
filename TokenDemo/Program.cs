using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using System.Security.Claims;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Abstractions.OpenIddictConstants.Permissions;
using static OpenIddict.Server.AspNetCore.OpenIddictServerAspNetCoreConstants;

var builder = WebApplication.CreateBuilder(args);

if (builder.Environment.IsDevelopment())
{
    builder.Services.AddAuthentication();

    // 本機練習用記憶體資料庫。每次啟動時，下面會重新註冊測試廠商。
    
    builder.Services.AddDbContext<TokenDbContext>(options => // AddDbContext<TokenDbContext>(...) 把 TokenDbContext 註冊到 ASP.NET Core，讓 OpenIddict 可以透過它存取資料。
    {
        options.UseInMemoryDatabase("TokenDemo"); // UseInMemoryDatabase("TokenDemo") 告訴 EF Core 把資料放在記憶體，並用 TokenDemo 作為這個資料庫的名稱。
        options.UseOpenIddict();    //把 OpenIddict 要用的資料模型加入 TokenDbContext，例如已註冊的廠商應用程式。 
                                    //OpenIddict 的 EF Core 套件已經定義好它要存哪些欄位，例如 ClientId、ClientSecret 和 Permissions。你的專案直接使用這套預設模型。
    });

    builder.Services.AddOpenIddict() // 這個專案要使用 OpenIddict，接下來設定它要負責哪些事
        .AddCore(options => options.UseEntityFrameworkCore().UseDbContext<TokenDbContext>())    // 這句是在告訴 OpenIddict：「要查廠商資料時，請用 EF Core，並透過 TokenDbContext 去查。」
                                                                                                //.AddCore(...) 是 OpenIddict 的一個方法，用來註冊和設定它的核心服務
        .AddServer(options =>       // .AddServer(options => { ... }) 是在註冊 OpenIddict 的授權伺服器功能，並設定它要怎麼處理廠商的換 Token 請求。
        {
            //廠商會打這個API BODY帶的是這四個欄位
            //Invoke - RestMethod 'http://localhost:5002/connect/token' - Method Post - Body @{
            //    grant_type = 'client_credentials'
            //    client_id = 'partner-app'
            //    client_secret = 'local-demo-secret'
            //    scope = 'orders.read'
            //}

            options.SetTokenEndpointUris("connect/token");  // OpenIddict 接管這條路由，並驗證廠商的憑證、流程與 scope。
            options.AllowClientCredentialsFlow();           //options.AllowClientCredentialsFlow(); 是在啟用 Client Credentials 流程。它告訴 OpenIddict，/connect/token 可以接受帶有這個欄位的請求： grant_type=client_credentials
            options.RegisterScopes("orders.read");          //廠商送 scope = orders.read，TokenDemo 查到這個名稱有登記，接著確認這家廠商有沒有權限申請。
                                                            //廠商送 scope = orders.write，你的 TokenDemo 沒有登記這個名稱，所以會回 invalid_scope。
            options.SetAccessTokenLifetime(TimeSpan.FromMinutes(5)); //Access Token 的有效期限設為 5 分鐘

            // 本機用臨時金鑰。保留 JWT 簽章，讓訂單 API 可透過公開金鑰驗證。
            // 程式在啟動時產生一組金鑰：私鑰和公鑰
            // 驗證廠商後，用私鑰對「標頭.內容」算出簽章, 回傳JWT給廠商
            // 廠商查訂單，帶上整張 JWT，訂單系統用公鑰確認簽章與「標頭.內容」相符
            // 訂單系統，驗證及權限檢查通過後，回傳訂單

            //廠商送出 POST / connect / token，OpenIddict 驗證廠商的憑證和權限。
            //驗證通過後，OpenIddict 先準備 JWT 的前兩段 標頭.內容。
            //OpenIddict 用私鑰對前兩段算出簽章，把它接成第三段，組成完整的 標頭.內容.簽章。
            //OpenIddict 把這整串 JWT放進回應的 access_token 欄位。到這一步，廠商才拿到 Token。

            options.AddEphemeralSigningKey();       // 程式啟動時用密碼學安全的隨機數產生一組新的公鑰和私鑰。
            options.AddEphemeralEncryptionKey();    // 程式啟動時會對產生的TOKEN進行加密
            options.DisableAccessTokenEncryption(); // 送給廠商的 TOKEN不用加密, 可以直接對JWT進行解析

            //本機練習用 HTTP 時，才加 DisableTransportSecurityRequirement()；正式環境保留 UseAspNetCore()，讓 OpenIddict 要求 HTTPS。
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

using Microsoft.AspNetCore.SignalR;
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

            options.AddEventHandler<OpenIddictServerEvents.HandleTokenRequestContext>(handler => //廠商的換 Token 請求通過驗證後，請執行我下面寫的程式
                handler.UseInlineHandler(context => //事件發生時，執行我直接寫在 { ... }
                {
                    // 執行到這裡時，走到這裡時，OpenIddict 已經驗過廠商的帳密。這裡只告訴它
                    // Token 代表誰、有何權限，以及要發給哪支 API。
                    var identity = new ClaimsIdentity("ClientCredentials"); //"ClientCredentials" 是你給這個身分的驗證方式名稱，會存到 identity.AuthenticationType
                    identity.SetClaim(Claims.Subject, context.Request.ClientId); //廠商的 client_id 寫進 identity，表示這張 Token 要代表哪個廠商。

                    var principal = new ClaimsPrincipal(identity);
                    principal.SetScopes(context.Request.GetScopes()); // 這次請求已通過檢查的權限記到 principal 上，讓 OpenIddict 發 Token 時知道要放哪些 scope。
                    principal.SetResources("orders-api"); // 對廠商說此token只適用於訂單類場所使用

                    // 在訂單系統那要寫以下過濾
                    //.AddJwtBearer("PartnerBearer", options =>
                    // {
                    //     options.Authority = "https://你的授權伺服器";
                    //     options.Audience = "orders-api"; // 設定這支 API 接受的 aud
                    // });

                    //principal（ClaimsPrincipal，證件夾）
                    //└── identity（ClaimsIdentity，廠商證件）
                    //    ├── AuthenticationType = "ClientCredentials"
                    //    └── Claims
                    //        ├── sub = "partner-app"   ← 代表誰
                    //        ├── oi_scp = "orders.read"   ← 可以做什麼
                    //        └── oi_rsrc = "orders-api"    ← 要給哪支 API 使用

                    // 把身分交回框架，由它簽發 Token 並組成 OAuth 回應。
                    context.SignIn(principal);

                    // 廠商收到的 access_token 是一整串用 . 分成三段的文字。
                    //{
                    //    "iss": "http://localhost:5002/", 誰發的。這裡是你的 TokenDemo。
                    //    "sub": "partner-app", 這張 Token 代表誰。你在 identity.SetClaim(...) 填入 partner-app。
                    //    "client_id": "partner-app", 哪個應用程式來申請。在這次 Client Credentials 流程裡，它和 sub 都是 partner-app。
                    //    "aud": "orders-api", 	對廠商說此token只適用於訂單類場所使用
                    //    "scope": "orders.read", 	可以做什麼。這裡是 orders.read。
                    //    "iat": 1800000000, 	何時簽發
                    //    "exp": 1800000300     何時到期
                    //}
                    return default; // 結束這段 handler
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

    //applications.CreateAsync(...)
    //    ↓ OpenIddict 管理服務請儲存服務新增廠商
    //OpenIddict 的 EF Core 儲存服務
    //    ↓ 按 UseDbContext<TokenDbContext>() 的設定取用
    //TokenDbContext
    //    ↓ 按 UseInMemoryDatabase("TokenDemo") 的設定儲存
    //記憶體資料庫 TokenDemo

    await applications.CreateAsync(new OpenIddictApplicationDescriptor
    {
        ClientId = "partner-app",
        ClientSecret = "local-demo-secret",
        ClientType = ClientTypes.Confidential, //這個廠商是能在後端保管密鑰的客戶端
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

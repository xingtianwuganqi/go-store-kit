# go-store-kit

用于 Go 后端的 StoreKit 2 内购校验库。支持校验交易、续订信息和 App Store Server Notifications V2 的 JWS，也可通过 App Store Server API 查询交易和订阅状态。需要 Go 1.23 或更高版本。

## 引入

模块发布后可用 `go get github.com/xingtianwuganqi/go-store-kit` 安装。使用本地检出时，在调用方项目的 `go.mod` 中加入以下配置，路径相对于该文件。

```go
require github.com/xingtianwuganqi/go-store-kit v0.0.0

replace github.com/xingtianwuganqi/go-store-kit => ../go-store-kit
```

## 校验购买

```go
import "github.com/xingtianwuganqi/go-store-kit"

// 初始化一次，可在多个请求间复用。
verifier, err := storekit.NewJWSVerifier(storekit.VerifierConfig{
    BundleID:    "com.example.app",
    Environment: storekit.EnvironmentSandbox,
})
if err != nil {
    return err
}
transaction, err := verifier.VerifyTransaction(ctx, signedTransactionInfo)
if err != nil {
    return err
}
```

发放权益前，业务服务需要核对商品、账户绑定（`AppAccountToken`）及撤销或到期状态，并以交易 ID 实现幂等。处理通知时，先调用 `VerifyNotification` 校验外层，再用 `VerifyTransaction` 和 `VerifyRenewal` 分别校验内嵌的签名数据，核对交易和续订信息的 `OriginalTransactionID`。配置应用校验时，通知的应用信息从 `data` 读取。续订信息的应用归属由关联交易确认。

库使用内置 Apple Root CA - G3、证书有效期和 App Store 签名证书扩展检查证书链，再验证 ES256 签名。证书有效期以服务端当前时间为准。校验在本地完成，涵盖签名和证书链，不含在线 OCSP 查询。[Apple JWS 文档](https://developer.apple.com/documentation/AppStoreServerNotifications/JWSDecodedHeader)

## 查询 Apple 服务器

```go
client := storekit.NewAppStoreServerClient(storekit.ServerConfig{
    IssuerID:       issuerID,
    KeyID:          keyID,
    PrivateKeyPath: pathToP8,
}, "com.example.app", storekit.EnvironmentSandbox, verifier)

confirmed, err := client.GetTransactionInfo(ctx, transaction.TransactionID, "")
```

查询返回经传入的 verifier 校验过的交易。核对返回的交易 ID、原始交易 ID、商品和账户后再使用。也可调用 `GetSubscriptionStatuses` 获取订阅状态及其中的交易和续订 JWS。处理这些 JWS 时使用同一套签名与业务校验。生产环境使用 `storekit.EnvironmentProduction`，API 调用的环境参数为空时使用客户端默认环境。[Apple API 认证文档](https://developer.apple.com/documentation/appstoreserverapi/generating-json-web-tokens-for-api-requests)

运行 `go test ./...` 可验证本地签名校验。

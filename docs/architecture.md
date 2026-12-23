# 架构

## 目标

把飞书 OAuth 2.0 桥接成一个符合 OIDC Core 1.0 的 provider，让 Headscale / Gitea 这类只认标准 OIDC 的下游服务能直接对接飞书登录。

## 运行方式

[Cloudflare Worker](cloudflare.md) 和 Go 服务都使用静态客户端和相同的签名算法。Worker 在浏览器的 HttpOnly Cookie 中保存签名载荷，在飞书往返的 state 中携带签名。回调校验当前注册信息，授权码加密数据在独立的 Durable Object 内一次性消费。下图和状态表说明 Go 版本。

## Go 组件

```
┌──────────┐                ┌──────────────────────────────┐              ┌──────────┐
│ Headscale│  OIDC (std)    │        feishu-oidc           │ OAuth2 (v2)  │ 飞书 open│
│  Gitea   ├───────────────▶│  single Go process, 6 routes ├─────────────▶│ platform │
│ 腾讯云   │                │                              │              └──────────┘
                            │  code store (AuthCodeTTL)   │
                            │  HMAC-signed state           │
                            │  RSA key on disk             │
                            └──────────────────────────────┘
```

- **feishu-oidc**：本仓库。单 Go 二进制，`internal/oidc` 手写 6 个端点，`internal/feishu` 手写飞书客户端。
- **飞书 open platform**：真正的用户身份源。每次登录都直接调 `user_info`。
- **下游**：Headscale、Gitea 走授权码（discovery / authorize / token / userinfo）；腾讯云 CAM 用户 SSO 走隐式（discovery / authorize / jwks）。

## 状态一览

| 数据 | 位置 | 生命周期 | 参考 |
|---|---|---|---|
| RSA 私钥 | 磁盘 `data/keys/rsa.pem` | 永久 | [`constants.DefaultKeyPath`](../internal/constants/constants.go) |
| `state` 参数 | HMAC 签名后放在 URL 里 | [`StateTTL`](../internal/constants/constants.go) | [`internal/oidc/state.go`](../internal/oidc/state.go) |
| 授权码 | 进程内加锁的 map | [`AuthCodeTTL`](../internal/constants/constants.go) | [`internal/oidc/codestore.go`](../internal/oidc/codestore.go) |
| id_token / access_token | 客户端自己保存的 JWT | [`IDTokenTTL`](../internal/constants/constants.go) / [`AccessTokenTTL`](../internal/constants/constants.go) | [`internal/oidc/token.go`](../internal/oidc/token.go) |
| 用户信息 | **无持久化**，每次登录从飞书 `user_info` 拉 | — | [`internal/feishu/client.go`](../internal/feishu/client.go) |

进程重启会丢：正在中途的授权码（用户重试即可）。**不会丢**：已签发的 JWT（RSA 私钥持久化）。

## 登录时序

```
Downstream            feishu-oidc                    Feishu
    │                     │                            │
    │ GET /authorize?     │                            │
    │  client_id=..&      │                            │
    │  redirect_uri=..&   │                            │
    │  state=..&nonce=..  │                            │
    ├────────────────────▶│                            │
    │                     │ verify client_id +         │
    │                     │  redirect_uri              │
    │                     │ sign state (HMAC)          │
    │                     │                            │
    │                     │ 302 → https://accounts     │
    │                     │  .feishu.cn/open-apis/     │
    │                     │  authen/v1/authorize?...   │
    │◀════════════════════┤ (browser follows)          │
    │                                                  │
    │                            (user consents in Feishu)
    │                                                  │
    │                     │ GET /feishu/callback?      │
    │                     │  code=..&state=..          │
    │                     │◀───────────────────────────┤
    │                     │                            │
    │                     │ verify state HMAC          │
    │                     │ POST /open-apis/authen/    │
    │                     │  v2/oauth/token            │
    │                     ├───────────────────────────▶│
    │                     │◀── {code:0,access_token,   │
    │                     │      expires_in,...}       │
    │                     │                            │
    │                     │ GET /open-apis/authen/     │
    │                     │  v1/user_info              │
    │                     ├───────────────────────────▶│
    │                     │◀── {code:0,msg,data:       │
    │                     │      {union_id,name,..}}   │
    │                     │                            │
    │                     │ mint local auth code       │
    │                     │  (AuthCodeTTL)      │
    │                     │                            │
    │ 302 → redirect_uri? │                            │
    │  code=..&state=..   │                            │
    │◀────────────────────┤                            │
    │                                                  │
    │ POST /token         │                            │
    │  code=..&           │                            │
    │  client_id/secret   │                            │
    ├────────────────────▶│                            │
    │                     │ verify client + code       │
    │                     │ sign id_token JWT (RS256)  │
    │                     │ sign access_token JWT      │
    │◀────────────────────┤ {id_token, access_token,   │
    │                     │  token_type:"Bearer",      │
    │                     │  expires_in}               │
    │                                                  │
    │ (optional) GET /userinfo Bearer <access_token>   │
    ├────────────────────▶│                            │
    │                     │ verify JWT (own RSA pub)   │
    │◀────────────────────┤ {sub,name,email,..}        │
    │                                                  │
```

## 隐式流程（`response_type=id_token` + `response_mode=form_post`）

腾讯云 CAM 用户 SSO 只会发 `id_token`，所以在 `/feishu/callback` 之后分叉：不铸授权码，直接签 `id_token` 并用一个自动提交的表单 POST 给下游。

```
Tencent Cloud         feishu-oidc                    Feishu
    │                     │                            │
    │ GET /authorize?     │                            │
    │  response_type=     │                            │
    │   id_token&         │                            │
    │  response_mode=     │                            │
    │   form_post&        │                            │
    │  client_id=..&      │                            │
    │  redirect_uri=..&   │                            │
    │  state=..&nonce=..  │                            │
    ├────────────────────▶│                            │
    │                     │ verify client_id +         │
    │                     │  redirect_uri              │
    │                     │ verify client 已开启       │
    │                     │  id_token + form_post      │
    │                     │ verify nonce 非空          │
    │                     │ sign state (HMAC，带 rt/rm)│
    │◀════════════════════┤ 302 → 飞书 authorize       │
    │                                                  │
    │                            (user consents in Feishu)
    │                                                  │
    │                     │ GET /feishu/callback       │
    │                     │◀───────────────────────────┤
    │                     │ verify state HMAC          │
    │                     │ 拉 token + user_info       │
    │                     ├───────────────────────────▶│
    │                     │◀───────────────────────────┤
    │                     │                            │
    │                     │ sign id_token JWT (RS256)  │
    │                     │  aud=client_id             │
    │                     │  nonce=原值                │
    │                     │ ── 不铸授权码 ──           │
    │ 200 text/html       │                            │
    │  <form method=post  │                            │
    │   action=redirect>  │                            │
    │  id_token / state   │                            │
    │◀────────────────────┤                            │
    │                     │                            │
    │ (browser auto-submits POST → redirect_uri)       │
    │ 腾讯云用 JWKS 验签，按 preferred_username 找 CAM 子用户
```

关键点：

- `response_type` / `response_mode` 在 `/authorize` 定好后写进 HMAC state（[`stateClaims`](../internal/oidc/state.go)），回调时**回放**而不是重新查配置——否则登录过程中改配置就能把授权码登录变成发 token。
- `nonce` 对隐式是**必填**。没有 nonce，签出来的 `id_token` 无法绑定到发起它的那次登录。
- 表单用 `html/template` 上下文转义渲染，并带 `Cache-Control: no-store` 与一次性 CSP script nonce（[`internal/oidc/formpost.go`](../internal/oidc/formpost.go)）。
- 隐式**不经过** `/token`，所以隐式客户端没有 client secret。

## 边界与后续演进

- **一个 issuer，一套飞书 app**。想接第二个飞书租户 → 起第二个实例。
- **Go 多实例扩容**需要把 `codeStore` 换成 Redis（`SETEX`/`GETDEL`）；其它组件已经无状态。
- **令牌有效期**由 `AccessTokenTTL` 和 `IDTokenTTL` 控制。下游可能缓存公钥或建立独立会话，轮换密钥无法保证会话立即终止。

# 接入 Headscale / Gitea / 腾讯云

## 两种流程，按下游能力二选一

| | 授权码流程 | 隐式流程 |
|---|---|---|
| `response_types` | `["code"]`（省略即此值） | `["id_token"]` |
| `response_mode` | 不填 | 必须 `"form_post"` |
| `secret` | **必填**（`/token` 用它认证） | **必须留空**（不会走 `/token`） |
| 结果怎么回下游 | 302 带 `code`，再 `POST /token` 换 token | 直接向 `redirect_uri` **POST** `id_token` |
| 谁用 | Headscale、Gitea | 腾讯云 CAM 用户 SSO |

隐式能力**按客户端显式开启**：没写 `response_types` 的客户端永远只接受 `response_type=code`，
拿 `id_token` 来问会被 `unsupported_response_type` 挡掉。

## 注册客户端

Worker 使用 [Worker 客户端管理](cloudflare.md#管理下游客户端)，Kubernetes 使用 [upsert-client.sh](../deploy/scripts/upsert-client.sh)。以下配置文件示例适用于本地 Go 服务。

1. 在 `configs/config.yaml` 的 `clients:` 里新增一段：

    ```yaml
    - id: <client_id>
      name: <展示名>
      secret: <openssl rand -hex 32>      # 仅授权码客户端
      redirect_uris:
        - <下游服务实际的回调 URL>
    ```

2. 重启 `feishu-oidc`（配置文件是启动时加载，改完必须重启）。
3. 到下游服务里填 OIDC 配置。issuer 用你 `configs/config.yaml` 里的 `server.issuer`。

关键：`redirect_uris` **必须与下游服务实际发起 OIDC 时用的 redirect_uri 精确一致**（大小写、query、末尾斜杠都算），否则 `/authorize` 会直接返回 `invalid_request`。

---

## Headscale

`config.yaml` (Headscale) 里加：

```yaml
oidc:
  only_start_if_oidc_is_available: true
  issuer: "https://oidc.example.com"
  client_id: "headscale"
  client_secret: "<和 feishu-oidc 里 clients[].secret 一致>"
  scope: ["openid", "profile", "email"]
  # 拿 preferred_username 作为 Headscale 用户名（英文名更适合当 tailnet 用户名）
  strip_email_domain: false
```

Headscale 的默认回调路径是 `<headscale_url>/oidc/callback`。所以在 `feishu-oidc` 里配：

```yaml
clients:
  - id: headscale
    secret: "…"
    redirect_uris:
      - "https://headscale.example.com/oidc/callback"
```

已知限制（来自 Headscale 官方 OIDC 文档）：OIDC groups **不能用于** Headscale ACL。当前 `feishu-oidc` 也不下发 `groups` claim。

---

## Gitea

Gitea 通过管理后台或 CLI 添加 OpenID Connect 认证源：

**Web UI**：`Site Administration → Authentication Sources → Add Authentication Source`

- Authentication Type: `OAuth2`
- Authentication Name: `Feishu`
- OAuth2 Provider: `OpenID Connect`
- Client ID (Key): `gitea`
- Client Secret: `<和 feishu-oidc 里 clients[].secret 一致>`
- OpenID Connect Auto Discovery URL: `https://oidc.example.com/.well-known/openid-configuration`
- Icon URL: 可留空
- Additional Scopes: `openid profile email`

回调 URL 会自动是 `https://gitea.example.com/user/oauth2/Feishu/callback`（`Feishu` 是上面的 Authentication Name，Gitea 会在 URL 里用这个名字）。

所以 `feishu-oidc` 那边要写：

```yaml
clients:
  - id: gitea
    secret: "…"
    redirect_uris:
      - "https://gitea.example.com/user/oauth2/Feishu/callback"
```

**注意**：Gitea 的 redirect URI 里的 `Feishu` 段就是你后台起的那个 Authentication Name，改名字要同步改这里。

如果要允许通过飞书首次登录自动创建 Gitea 账号，在 Gitea `app.ini` 里：

```ini
[service]
DISABLE_REGISTRATION = false

[oauth2_client]
ACCOUNT_LINKING = auto
USERNAME = preferred_username
UPDATE_AVATAR = true
```

---

## 腾讯云 CAM 用户 SSO（隐式 + form_post）

腾讯云的 `CreateUserOIDCConfig` 把 `ResponseType` **写死为 `id_token`**，所以这个客户端走隐式流程，不用授权码，也没有 client secret。

`feishu-oidc` 侧：

```yaml
clients:
  - id: "tencent-user-sso"
    name: "Tencent Cloud User SSO"
    response_types: ["id_token"]
    response_mode: "form_post"
    redirect_uris:
      - "<腾讯云控制台生成的 Redirect URL，原样复制>"
```

腾讯云控制台（访问管理 → 身份提供商 → 用户 SSO）侧：

| 腾讯云字段 | 填什么 |
|---|---|
| 身份提供商 URL / `IdentityUrl` | `server.issuer` |
| 公钥 / `IdentityKey` | `{issuer}/jwks.json` 里的 RSA 公钥 |
| 客户端 ID / `ClientId` | `tencent-user-sso`（与 `clients[].id` 一致，会成为 `aud`） |
| 授权请求 Endpoint / `AuthorizationEndpoint` | `{issuer}/authorize` |
| 授权请求 Response type | `id_token` |
| 授权请求 Response mode | `form_post` |
| 授权请求 Scope | `openid profile email` |
| 用户名映射字段 / `MappingFiled` | `preferred_username` |

映射字段之所以是 `preferred_username`：CAM 子用户名用企业邮箱前缀，而 `preferred_username` 正是由企业邮箱 local-part 推导出来的（见 [feishu-mapping.md](feishu-mapping.md)）。**不要**改用 `sub`——`sub` 是飞书 `union_id`，不是人能记住的用户名。

⚠️ **Redirect URL 必须用腾讯云控制台实际生成的那一个**（形如 `https://cloud.tencent.com/sso/oidc/post?uin=<主账号UIN>`，含 query 参数一起精确匹配）。不要用占位地址上线：占位地址会让客户端"看起来已注册"，但登录永远走不通。

### 与角色 SSO 的区别

腾讯云的 **OIDC 角色 SSO** 是另一回事：那条路径腾讯云不发起浏览器跳转，也**没有任何 redirect URI**，由你自己的应用拿到 ID Token 后调 `AssumeRoleWithWebIdentity` 换 STS 临时凭证。本节讲的是**用户 SSO**（登录控制台）。

---

## 冒烟测试新客户端

授权码客户端：

```bash
# 手工走一遍 authorize，看是否 302 到飞书
curl -sSI "https://oidc.example.com/authorize?\
response_type=code&\
client_id=<你新加的 id>&\
redirect_uri=<对应的 redirect_uri>&\
scope=openid+profile+email&\
state=test123" | grep -i location
```

隐式客户端（`nonce` 是必填的，缺了会被拒）：

```bash
curl -sS "https://oidc.example.com/authorize?\
response_type=id_token&\
response_mode=form_post&\
client_id=tencent-user-sso&\
redirect_uri=<腾讯云给的 Redirect URL，URL-encode 后>&\
scope=openid+profile+email&\
state=test123&\
nonce=test456" -D - -o /dev/null | grep -i location
```

两者期望一致：`Location: https://accounts.feishu.cn/open-apis/authen/v1/authorize?...`。

如果返回 `invalid_client` 或 `invalid_request`，检查 `id` / `redirect_uris` 是否一字不差；返回 `unsupported_response_type` 说明这个客户端没开 `response_types: ["id_token"]`。

浏览器里走完飞书登录后，隐式客户端收到的不是 302，而是一个自动提交的 HTML 表单，`POST` 到 `redirect_uri`，隐藏字段是 `id_token` 和原样回传的 `state`。

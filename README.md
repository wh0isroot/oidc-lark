# oidc-lark

把飞书 OAuth 2.0 登录转换为 OpenID Connect，供 Headscale、Gitea 和腾讯云 CAM 等服务使用。每次登录均从飞书读取用户信息，无需用户表、Redis 或 PostgreSQL。

| 运行方式 | 一次性授权码 | 部署说明 |
|---|---|---|
| Cloudflare Workers · TypeScript | 每个授权码对应一个 Durable Object，短期保存加密数据 | [Worker 部署与客户端管理](docs/cloudflare.md) |
| Go 单二进制 | 进程内存，单副本 | [容器与 Kubernetes](docs/deployment.md) |

两种方式均提供 RS256 签名、发现文档、JWKS、授权码和按客户端启用的隐式 `id_token` + `form_post` 流程。Worker 额外支持 S256 PKCE 和同域登录自检。

## Cloudflare Worker

首页提供同域登录自检。客户端可从 `/.well-known/openid-configuration` 获取 OIDC 元数据，从 `/jwks.json` 获取签名公钥。

```bash
cd worker
npm ci
npm test
npm run deploy -- --dry-run
```

测试使用临时密钥和模拟的飞书响应。自行部署时请通过 `OIDC_DOMAIN` 或 Git 忽略的 `worker/deployment.local.json` 提供域名，再按[首次部署步骤](docs/cloudflare.md)准备飞书应用和独立的 Worker Secrets。

## 本机运行 Go 服务

```bash
# 1. 装依赖
go mod tidy

# 2. 生成配置
cp configs/config.example.yaml configs/config.yaml
# 分别用 openssl rand -hex 32 生成 state HMAC 和各个授权码客户端的 secret
# 填写飞书凭据、server.issuer、redirect_uri 和各个客户端的 redirect_uris，移除未使用的示例客户端

# 3. 跑
make run
```

首次启动会在 `data/keys/rsa.pem` 生成 2048-bit RSA 私钥（自动 chmod 0600）。

## 两种运行方式共有的端点

| 路径 | 用途 |
|---|---|
| `GET /.well-known/openid-configuration` | OIDC discovery |
| `GET /jwks.json` | RSA 公钥 JWKS |
| `GET /authorize` | 下游 OIDC 客户端入口（`code` 或 `id_token`） |
| `GET /feishu/callback` | 飞书回调；授权码 302 回下游，隐式 form_post 出 `id_token` |
| `POST /token` | 用授权码换 id_token / access_token |
| `GET /userinfo` | 验证 bearer JWT 后返回 claims |
| `GET /healthz` | 存活探针 |

## 冒烟测试

```bash
# 服务起来后：
curl -s http://localhost:8080/.well-known/openid-configuration | jq
curl -s http://localhost:8080/jwks.json | jq
curl -s http://localhost:8080/healthz
```

## 部署与接入

- 容器化 / k3s：见 [docs/deployment.md](docs/deployment.md)
- Headscale / Gitea 客户端配置：见 [docs/client-onboarding.md](docs/client-onboarding.md)
- 架构与时序图：见 [docs/architecture.md](docs/architecture.md)
- 飞书字段 ↔ OIDC claims 对照：见 [docs/feishu-mapping.md](docs/feishu-mapping.md)

## 设计边界（有意为之）

- 每次登录都重新读取飞书信息。已签发的 JWT 在到期前仍可能有效
- 不实现 `refresh_token` 授权类型 → 下游用完 access_token 就重新走一次登录，飞书是 SSO 无感
- 不实现 dynamic client registration → 下游数量有限，静态配置更简单更安全
- 不实现 `fragment` response mode → fragment 不会发到下游服务端，完成不了登录；隐式只支持 `form_post`
- 不实现 consent 页 → 下游都是配置里写死的可信内部服务，弹 consent 是仪式感

需要以上任何能力，先在 issue 里讨论，别直接改成有状态设计。

## 许可证

[MIT](LICENSE) · Copyright (c) 2026 oidc-lark contributors

# oidc-lark

将**飞书 OAuth 2.0** 桥接为标准 **OpenID Connect (OIDC)** provider，供 Headscale、Gitea 等只认 OIDC 的下游使用。

## 一句话说明设计

- **纯透传 bridge**：不建用户表，每次登录都直接从飞书拉信息。
- **无用户表**。Go 授权码在进程内存中，Worker 按码分配 Durable Object 保存加密数据，两者均按 `AuthCodeTTL` 到期。State 使用 HMAC，access/id token 是自包含 JWT。
- **Go 单二进制**：Go 原生 `net/http` + JWT 库。协议部分手写（约 700 行），没有引入 Hydra / Dex / zitadel-oidc 这类外部 OIDC server 依赖。
- **静态客户端**：Headscale、Gitea、腾讯云的 `client_id/client_secret/redirect_uri` 由 Go 的 `configs/config.yaml` 或 Worker 的 `CLIENTS` Secret 提供。

## 两种流程

| | 授权码（默认） | 隐式 |
|---|---|---|
| `clients[].response_types` | `["code"]`，省略即此值 | `["id_token"]` |
| `clients[].response_mode` | 不填 | `"form_post"` |
| `clients[].secret` | 必填 | 必须留空 |
| 回下游 | 302 带 `code` → `POST /token` | 自动提交表单 **POST** `id_token` |
| 谁在用 | Headscale、Gitea | 腾讯云 CAM 用户 SSO |

隐式**必须按客户端显式开启**。这条是不变量：给某个客户端加 `id_token` 绝不能让别的客户端也能拿 token，否则 Gitea/Headscale 会静默变成隐式客户端。`fragment` 有意不实现——fragment 不会发到下游服务端，登不进去。

## 目录树

```
.
├── AGENTS.md                     ← 你在这里（顶层导航）
├── README.md                     人类快速上手
├── docs/
│   ├── architecture.md           数据流 + OIDC / 飞书时序图
│   ├── feishu-mapping.md         飞书字段 ↔ OIDC claims / scopes 对照
│   ├── deployment.md             docker-compose / k3s 部署
│   └── client-onboarding.md      Headscale + Gitea 接入示例配置
├── cmd/feishu-oidc/main.go       启动入口，装配 HTTP mux
├── cmd/oidc-config/main.go       运维工具：保留式改写 config.yaml 的 clients 条目
├── cmd/worker-assets/main.go     将 Go 协议常量和 html/template 表单导出给 Worker
├── worker/                       TypeScript Worker、cf 配置、测试和首次部署工具
├── internal/
│   ├── config/                   YAML 配置加载与校验
│   ├── constants/                magic values / 路径 / TTL 集中处
│   ├── feishu/                   飞书 OAuth 客户端（解 {code,msg,data} 包装）
│   ├── keys/                     RSA 签名密钥（首次生成 + 持久化 + JWKS）
│   ├── oidc/                     6 个 OIDC 端点 + state + 授权码内存表 + form_post 渲染
│   └── httputil/                 通用 HTTP / 错误响应 helper
├── configs/config.example.yaml   配置样例
├── deploy/                       k8s manifests + 发布脚本（见 deploy/README.md）
├── Dockerfile
├── docker-compose.yml
├── Makefile
└── go.mod
```

## 6 个端点

| 路径 | 作用 | 状态 |
|---|---|---|
| `GET /.well-known/openid-configuration` | Discovery 元数据 | 无状态 |
| `GET /jwks.json` | RSA 公钥 JWKS | 无状态 |
| `GET /authorize` | 校验下游 client / response_type / response_mode，签发 state，302 到飞书 | 无状态（HMAC state） |
| `GET /feishu/callback` | 飞书回调 → 解包 token/user_info → 授权码 302 回下游，或隐式直接 form_post 出 `id_token` | 一次性授权码（隐式不用） |
| `POST /token` | 用 code 换 access_token + id_token JWT | 一次性授权码 |
| `GET /userinfo` | Bearer JWT → 解出 claims | 无状态 |

## Claims 映射

参见 [docs/feishu-mapping.md](docs/feishu-mapping.md)。核心：

| OIDC claim | 来源 |
|---|---|
| `sub` | `feishu.user_info.data.union_id`（跨应用稳定） |
| `name` | `feishu.user_info.data.name` |
| `preferred_username` | 邮箱前缀，回退到 ASCII 英文名或清洗后的姓名 |
| `email` | `feishu.user_info.data.enterprise_email` \|\| `feishu.user_info.data.email` |
| `email_verified` | 仅企业邮箱为 `true` |
| `picture` | `feishu.user_info.data.avatar_url` |
| `phone_number` | `feishu.user_info.data.mobile` |

## Agent 工作要点

- **不要引入用户表 / Postgres**。这是一个纯 bridge，用户身份的唯一真相在飞书。要"记录用户"的需求先反回业务方，别改成有状态设计。
- **magic values 都集中在 [internal/constants](internal/constants/constants.go)**。任何 URL、TTL、scope、cookie 名新增都放这里，不要散在业务代码里。更新后在 `worker/` 运行 `npm run generate`，提交同步的 `src/protocol.json`。Worker 在共享的 Go 模板上用 HTMLRewriter 填充已验证的属性，禁止拼接带 token 的 HTML。
- **飞书 v2 token 为平铺 JSON，v1 user_info 使用 data 包装**。Go 和 Worker 分别通过 [internal/feishu](internal/feishu/client.go) 和 [worker/src/feishu.ts](worker/src/feishu.ts) 统一解码。
- **私钥文件**（`data/keys/rsa.pem`）**不进 git**（`.gitignore` 已排除）。首次启动自动生成并 chmod 0600；生产用 k8s secret 挂进来。
- **form_post 页面只能用 `html/template` 渲染**（[internal/oidc/formpost.go](internal/oidc/formpost.go)）。这个页面带着 ID Token，改成 `text/template` 或字符串拼接就等于开了 XSS。`redirect_uri` 在渲染前必须已经通过精确匹配校验——`writeFormPost` 是 token 离开本服务的那一步。
- **client / redirect_uri 校验没过之前不许跳转**（OIDC Core §3.1.2.6）。校验过之后的协议错误才按 response mode 回传，且只回 error，永远不回 token。
- **文档与代码一致性**：`docs/*.md` 引用 URL / TTL / scope 时**用变量名**指向 constants 常量，而不是硬编码值。改常量记得同步文档。
- **改线上 client 配置只走 [`deploy/scripts/upsert-client.sh`](deploy/scripts/upsert-client.sh)**。Worker 设置 `OIDC_TARGET=worker`，先确认本地私有客户端清单是最新版本。它保留 RSA、state HMAC、飞书凭据和其它 client 的 secret，并用 `internal/config` 自身的校验拦下 pod 起不来的配置。`apply.sh` 只在配置 Secret 不存在时生成；`FORCE_ROTATE=1` 会同时轮换 RSA 和全部 client secret，是灾难恢复开关，不是发布手段。
- **镜像身份只有一个来源**：CI 推 `IMAGE_REPO`（[`deploy/scripts/lib.sh`](deploy/scripts/lib.sh)）并按 commit 短 sha 打 tag，部署清单必须引用同一个仓库。GitHub Actions 手动触发镜像发布，Worker 单独部署。

## 相关文档索引

- Cloudflare Worker：[docs/cloudflare.md](docs/cloudflare.md)

- 架构与时序：[docs/architecture.md](docs/architecture.md)
- 飞书字段映射：[docs/feishu-mapping.md](docs/feishu-mapping.md)
- 部署：[docs/deployment.md](docs/deployment.md)
- 接入 Headscale / Gitea：[docs/client-onboarding.md](docs/client-onboarding.md)

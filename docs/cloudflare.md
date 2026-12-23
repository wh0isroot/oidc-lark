# Cloudflare Workers 部署

[worker/](../worker/) 是独立的 TypeScript Worker。运行时无需 Go 服务、外部数据库或回源。Worker 名称、绑定和兼容日期由 [cloudflare.config.ts](../worker/cloudflare.config.ts) 定义。生产只绑定指定域名，关闭 workers.dev 和预览地址。域名按环境变量 `OIDC_DOMAIN`、本地 `worker/deployment.local.json`、示例值的顺序读取。示例值只用于离线构建和测试。

## 飞书自建应用

1. 在飞书开放平台的「开发配置 → 安全设置 → 重定向 URL」登记 `ISSUER + PathCallback`。这里填写桥接服务的回调。下游的回调只登记在各自的 OIDC 客户端里。
2. 在「权限管理 → 用户身份权限」申请 [FeishuDefaultScopes](../internal/constants/constants.go) 所含的基本信息、邮箱信息和受雇信息。企业邮箱需要租户启用飞书邮箱。仅在需要手机号时添加 `FeishuScopeUserPhone`。详见[字段映射](feishu-mapping.md)和[飞书官方文档](https://open.feishu.cn/document/uAjLw4CM/ukTMukTMukTM/reference/authen-v1/user_info/get)。
3. 发布应用，确认可用范围包含需要登录的用户。只把 App Secret 交给本服务，下游使用独立的客户端密钥。

## 构建与首次部署

使用 Node.js 24 或更高版本。运行测试需要本机可以执行 workerd。Go 仅用于同步协议文件和执行客户端更新工具。以下命令从仓库根目录开始。

```bash
cd worker
npm ci
# 只在本机保存实际域名。请将示例主机名换成自己的域名。
printf '%s\n' '{"domain":"oidc.example.com"}' > deployment.local.json
npm test
npm run deploy -- --dry-run
npx cf auth login
```

请勿在公开 CI 中传入生产域名，部署工具会打印绑定值。首次发布前，用密码管理器或终端安全输入为当前进程设置 `FEISHU_APP_ID` 和 `FEISHU_APP_SECRET`。确认 Cloudflare 账号、域名和 Worker 名称正确。下列步骤只用于全新的实例。

```bash
npm run bootstrap
unset FEISHU_APP_ID FEISHU_APP_SECRET
npm run deploy -- --secrets-file .secrets/initial.json
npm run smoke
```

`bootstrap` 使用独立随机密钥生成两个权限为 0600 的文件，拒绝覆盖原文件。备份时使用加密存储。Cloudflare 不提供 Secret 值的回读。

- `.secrets/initial.json` 是首次部署的快照，包含全部凭据。将其移入安全保管位置，后续发布不要重新上传旧快照。
- `.secrets/clients.json` 是可维护的客户端清单。更新时请使用最新副本。不要加入 Git、构建产物或工单。

| 绑定 | 内容 |
|---|---|
| `ISSUER` | 由配置中的域名生成的 HTTPS 源，不带末尾斜杠 |
| `FEISHU` | Secret，含 `app_id` 和 `app_secret` 的 JSON 对象 |
| `SIGNING_KEY` | Secret，RSA 私钥 JWK。仅公开其公钥参数 |
| `STATE_SECRET` | Secret，独立随机 HMAC 密钥 |
| `CLIENTS` | Secret，使用与 Go 版客户端相同字段的 JSON 数组 |

## 日常发布与验证

```bash
cd worker
npm ci
npm test
npm run deploy
npm run smoke
```

`npm test` 会生成 Worker 类型、类型检查、构建，并在本地 workerd 中用模拟飞书响应执行登录测试。`deploy` 使用刚生成的构建产物并保留已有 Secrets。只改代码时无需输入凭据。轮换飞书密钥时单独更新 `FEISHU`，保留另外三个 Secret。

`npm run smoke` 对配置的公网域名检查发现文档、公钥、存活、就绪、无效请求与拒绝授权路径，不会代替用户完成飞书登录。`PathHealth` 只检查进程响应。`PathReady` 校验本地绑定和密钥导入，不向飞书发请求。

首次部署会创建 `CheckClientID`，仅允许 `ISSUER + PathCheckCallback`，使用授权码和 S256 PKCE。在首页点击登录，可验证真实飞书授权、授权码兑换与两种令牌的签名。结果页只显示是否通过及有无邮箱。未配置该客户端时，首页转向发现文档。

## 管理下游客户端

从仓库根目录执行 [upsert-client.sh](../deploy/scripts/upsert-client.sh)。`OIDC_TARGET=worker` 选择 Worker，默认仍为 Kubernetes。工具先校验完整客户端清单，再用标准输入更新 `CLIENTS`。其它 Secret 保持原值。确保本地清单是当前生产版本，避免多人从旧副本同时编辑。可用 `WORKER_CLIENTS` 指定私有清单路径。

以下示例给新客户端生成一次独立密钥，需预先将 `CLIENT_REDIRECT_URI` 设为下游提供的精确 HTTPS 回调。若密钥已存在，直接复用密钥文件。

```bash
umask 077
test -f worker/.secrets/headscale.key || openssl rand -hex 32 > worker/.secrets/headscale.key
export OIDC_TARGET=worker
DRY_RUN=1 ./deploy/scripts/upsert-client.sh \
  -id headscale -secret-file worker/.secrets/headscale.key \
  -redirect-uri "${CLIENT_REDIRECT_URI:?set the exact callback}"
CONFIG_BACKUP=worker/.secrets/clients-before.json ./deploy/scripts/upsert-client.sh \
  -id headscale -secret-file worker/.secrets/headscale.key \
  -redirect-uri "$CLIENT_REDIRECT_URI"
unset OIDC_TARGET
```

将客户端 ID、该客户端专属密钥和 `ISSUER` 配置到下游。省略 `response_types` 时仅可走授权码流程。腾讯云等隐式客户端必须显式指定 `-response-types id_token -response-mode form_post`，不传 `-secret-file`。详见[接入示例](client-onboarding.md)。

## 协议和数据边界

- [协议常量](../internal/constants/constants.go)与 Go 的 [html/template](../internal/oidc/formpost.go) 是共用来源。修改后在 `worker/` 运行 `npm run generate`，提交生成的 [protocol.json](../worker/src/protocol.json)。Worker 仅通过 HTMLRewriter 对模板预定义属性写值，表单使用 CSP nonce。
- 浏览器通过安全的 HttpOnly Cookie 保存状态载荷，飞书往返的 state 携带 HMAC。两者缺一不可，按 `StateTTL` 过期。回调时再次检查客户端、流程和准确的回调地址。
- 每个授权码对应一个 SQLite Durable Object。对象名来自授权码摘要，仅保存加密内容和到期时间。兑换用同步事务取出并删除，同时检查 `AuthCodeTTL`。即使清理闹钟延迟，过期码也不能兑换。无用户表，飞书访问令牌不落库。
- 仅签发 `IDTokenTTL` 和 `AccessTokenTTL` 约束的 JWT，只有 access token 可访问 UserInfo。个人邮箱不会标成已验证。Worker 依据下游申请的 scope 过滤返回字段。
- Worker 禁用自动请求日志，并对日志与追踪中的 URL 查询参数脱敏。排查登录失败时勿记录回调参数、Cookie、令牌、用户资料或 Secret。

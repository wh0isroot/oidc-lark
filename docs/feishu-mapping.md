# 飞书字段 ↔ OIDC claims 对照

飞书 `user_info` 的返回体（`data` 内容）里选字段拼装 OIDC claims。Go 映射在 [claims.go](../internal/oidc/claims.go) 的 `fromFeishu`，Worker 映射在 [feishu.ts](../worker/src/feishu.ts) 的 `exchange`。

## claim 映射

| OIDC claim | 来源（`feishu.UserInfo` 字段） | 备注 |
|---|---|---|
| `sub` | `union_id` | **跨飞书应用稳定**，是最合适的稳定标识。切勿换 `open_id`（换应用会变） |
| `name` | `name` | 中文姓名 |
| `preferred_username` | 邮箱前缀 ⇒ ASCII `en_name` ⇒ 清洗后的 `name` | 用作 Headscale / Gitea 登录用户名，建议企业里配英文名 |
| `email` | `enterprise_email` ⇒ 回退到 `email` | 优先企业邮箱：由 IT 管控，稳定 |
| `email_verified` | `true`（走企业邮箱时）/ `false`（走个人邮箱时，Go 版可省略该字段） | 因为 IT 可以确保企业邮箱有效 |
| `picture` | `avatar_url` | 原图；也可以在下游改用 `avatar_middle` 缩略图 |
| `phone_number` | `mobile` | 只在有 `contact:user.phone:readonly` scope 时返回 |

## 请求飞书的 scope

`feishu-oidc` 在 `/authorize` 时向飞书请求的 scope 列表定义在 [`constants.FeishuDefaultScopes`](../internal/constants/constants.go)。默认组合：

- `contact:user.base:readonly` — 拿 `name` / `en_name` / `avatar_url` / `union_id` / `open_id`
- `contact:user.email:readonly` — 拿 `email`（用户在飞书档案里填的个人邮箱）
- `contact:user.employee:readonly` — 拿 `enterprise_email`（IT 在飞书管理后台维护的企业邮箱）+ `employee_no`

**顺序注意**：`fromFeishu` 优先取 `enterprise_email`，缺则回退到个人 `email`。要让企业邮箱真正下发下来，除了这里申请 scope，还得在飞书应用后台"权限管理"里把这三条权限都申请开通（申请后可能要审核，`user.employee:readonly` 通常算敏感权限）。

Worker 只在下游请求 `ScopePhone` 时追加 `FeishuScopeUserPhone`。Go 版想要手机号还需追加 `contact:user.phone:readonly`，同样在飞书后台同步申请。

## 下游 client 的 scope

Headscale / Gitea 只需要向 `feishu-oidc` 请求 OIDC 标准 scope：

```
openid profile email
```

`openid` 是 OIDC 必须；`profile`/`email` 对应上面 claim 表的字段范围。手机号需要加 `phone`。

## 飞书响应格式（**两种，别混**）

飞书两个端点用了**不同** shape，`internal/feishu/client.go` 里分开处理：

| 端点 | 请求体 | 响应 shape | 解码 |
|---|---|---|---|
| `POST /open-apis/authen/v2/oauth/token` | `application/json` | 平铺 OAuth2 + 顶层 `code` int：`{"code":0,"access_token":"...","expires_in":7200,...}` | `json.Unmarshal` → `TokenResponse` 直接判 `Code != 0` |
| `GET /open-apis/authen/v1/user_info` | 无 | 传统信封：`{"code":0,"msg":"success","data":{...}}` | `decodeWrapped` 拆 `data` 到 `UserInfo` |

历史坑：v1→v2 迁移时飞书把 token 端点改成了 RFC 6749 平铺 shape 但保留了顶层 `code`；如果按信封 shape 解，`code=0` 混过 success 检查，`data` 为空，最终 `access_token` 是空串，callback 报 `feishu token exchange failed`。

规则：新增飞书端点先在 [package doc](../internal/feishu/client.go) 里登记它属于哪种 shape，再写 handler。业务代码禁止直接 `json.Unmarshal` 飞书响应。

## 参考

- 飞书 `authorize`：https://open.feishu.cn/document/uAjLw4CM/ukTMukTMukTM/reference/authen-v1/authorize/get
- 飞书 `oauth/token` v2：https://open.feishu.cn/document/uAjLw4CM/ukTMukTMukTM/authentication-management/access-token/get-user-access-token
- 飞书 `user_info`：https://open.feishu.cn/document/uAjLw4CM/ukTMukTMukTM/reference/authen-v1/user_info/get

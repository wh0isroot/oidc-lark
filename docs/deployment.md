# Go 部署

使用 Cloudflare Workers 时请看 [Worker 部署](cloudflare.md)。

## docker-compose（推荐做本地和小规模生产）

```bash
# 一次性准备
cp configs/config.example.yaml configs/config.yaml
# 编辑 configs/config.yaml，至少填：
#   server.issuer            这个服务对外的 https URL
#   feishu.app_id / app_secret / redirect_uri
#   state.hmac_secret       openssl rand -hex 32
#   clients[].secret        openssl rand -hex 32
#   clients[].redirect_uris 每个下游服务的回调地址

# 起
make compose-up
# 或
docker compose up --build -d

# 冒烟
curl -s http://localhost:8080/.well-known/openid-configuration | jq
```

关键挂载：

- `configs/config.yaml → /app/configs/config.yaml`（只读）
- `data/keys → /app/data/keys`（读写；首次启动会写 `rsa.pem`）

RSA 私钥文件是 chmod 0600，容器内是 `nonroot` 用户，宿主目录属主要能让容器用户读写。生产环境建议把私钥换成 k8s Secret 挂进来（下文）。

## 反向代理（Caddy 示例）

```caddy
oidc.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

`server.issuer` **必须**等于反代对外域名（含 scheme，无末尾 `/`），例如 `https://oidc.example.com`。

## k3s / k8s

Go 服务的 Kubernetes 示例、镜像身份约定、发布与回滚步骤在
[`deploy/README.md`](../deploy/README.md)。本节是通用原理和最小骨架，不要
把它当成生产发布步骤照抄。

关键点：

1. RSA 私钥用 `Secret` 挂到 `/app/data/keys/rsa.pem`
2. `config.yaml` 用 `ConfigMap` 挂到 `/app/configs/config.yaml`，但 secret（`app_secret`、`state.hmac_secret`、`clients[].secret`）走 `envFrom` + 配置文件模板注入更安全（当前实现直接读 YAML，简单起见可以整个 config 都放 `Secret`）
3. Service 端口 `8080`，前面挂 Ingress + TLS

最小 manifest 骨架（示意，未包含 TLS）：

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: feishu-oidc-config
type: Opaque
stringData:
  config.yaml: |
    server:
      addr: ":8080"
      issuer: "https://oidc.example.com"
    feishu:
      app_id: "cli_xxx"
      app_secret: "xxx"
      redirect_uri: "https://oidc.example.com/feishu/callback"
    keys:
      path: "/app/data/keys/rsa.pem"
    state:
      hmac_secret: "REPLACE_hex32"
    clients:
      - id: headscale
        secret: "REPLACE_hex32"
        redirect_uris: ["https://headscale.example.com/oidc/callback"]
      - id: gitea
        secret: "REPLACE_hex32"
        redirect_uris: ["https://gitea.example.com/user/oauth2/feishu/callback"]
---
apiVersion: v1
kind: Secret
metadata:
  name: feishu-oidc-rsa
type: Opaque
data:
  rsa.pem: BASE64_OF_PRIVATE_KEY
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: feishu-oidc
spec:
  replicas: 1                # ⚠️ 当前用进程内 code store，只能单副本。多副本先接 Redis。
  selector: {matchLabels: {app: feishu-oidc}}
  template:
    metadata: {labels: {app: feishu-oidc}}
    spec:
      containers:
        - name: app
          image: feishu-oidc:0.1.0
          args: ["-config", "/app/configs/config.yaml"]
          ports: [{containerPort: 8080}]
          volumeMounts:
            - {name: cfg, mountPath: /app/configs, readOnly: true}
            - {name: key, mountPath: /app/data/keys, readOnly: true}
          livenessProbe:  {httpGet: {path: /healthz, port: 8080}, periodSeconds: 30}
          readinessProbe: {httpGet: {path: /healthz, port: 8080}, periodSeconds: 10}
      volumes:
        - name: cfg
          secret: {secretName: feishu-oidc-config, items: [{key: config.yaml, path: config.yaml}]}
        - name: key
          secret: {secretName: feishu-oidc-rsa,   items: [{key: rsa.pem,     path: rsa.pem}]}
---
apiVersion: v1
kind: Service
metadata: {name: feishu-oidc}
spec:
  selector: {app: feishu-oidc}
  ports: [{port: 80, targetPort: 8080}]
```

## replicas 与状态

进程内 `codeStore` 决定了**当前实现只能单副本**。多副本部署的话同一个用户 `/authorize` 和 `/token` 请求可能命中不同 pod，导致 code 找不到。

要横向扩容，把 [`internal/oidc/codestore.go`](../internal/oidc/codestore.go) 换成 Redis `SETEX` + `GETDEL`（一次性消费），其它组件已经无状态。

## 备份

只有 `data/keys/rsa.pem` 需要备份。丢了这一个文件相当于所有 JWT 失效，下游用户需要重新登录。

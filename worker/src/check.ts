import { authorize } from "./authorize";
import type { Config } from "./config";
import { challenge, cookie, duplicate, failure, random, setCookie } from "./http";
import { token, verify } from "./token";
import protocol from "./protocol.json";

const { paths, checkId, checkCookie, scope } = protocol;

// No user-supplied strings or personal details enter these status pages.
export function statusPage(status: "start" | "ok" | "failed", email?: boolean) {
  const title = { start: "飞书登录自检", ok: "登录验证通过", failed: "未完成登录" }[status];
  const description = {
    start: "用飞书验证 OIDC 登录和邮箱权限。",
    ok: email ? "身份和邮箱信息均已返回。" : "身份已验证，飞书未返回邮箱。",
    failed: "请检查飞书授权和应用权限后重试。",
  }[status];
  const page = `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title>
<style>
:root{color-scheme:light dark;--ink:#182138;--dim:#535f78;--bg:#f5f7fb;--link:#184acc}
@media(prefers-color-scheme:dark){:root{--ink:#f4f6ff;--dim:#b6c2da;--bg:#111624;--link:#9ab6ff}}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.65 system-ui,sans-serif;display:grid;place-items:center;min-height:100svh}
main{width:min(22rem,85%);padding-block:3rem}h1{font-size:1.8rem;line-height:1.3;margin:1.2rem 0 .6rem}
p{margin:0;color:var(--dim)}a{color:var(--link);text-underline-offset:4px}
.action{display:block;background:#2454d8;color:white;border-radius:.65rem;text-decoration:none;text-align:center;font-weight:600;padding:.8rem;margin:1.8rem 0}
.action:hover{background:#153fb5}footer{display:flex;gap:1.5rem;justify-content:center;font-size:.88rem}
svg{display:block;color:var(--link)}
</style></head><body><main>
<svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round" aria-hidden="true">
<path d="M12 2 3.5 5v6c0 5 3.5 8.4 8.5 11 5-2.6 8.5-6 8.5-11V5Z"/><path d="m8.5 11.5 2.4 2.4 4.9-5"/></svg>
<h1>${title}</h1><p>${description}</p>
<a class="action" href="${paths.check}">${status === "start" ? "使用飞书登录" : "重新验证"}</a>
<footer><a href="${paths.discovery}">OIDC 配置</a><a href="${paths.jwks}">签名公钥</a></footer>
</main></body></html>`;
  return new Response(page, { status: status === "failed" ? 400 : 200, headers: {
    "Content-Type": "text/html; charset=utf-8",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
  } });
}

// Optional same-origin confidential client. No external callback or tokens
// are exposed by this check. It exercises the regular OIDC handlers in-process.
export async function check(request: Request, url: URL, config: Config, ctx: ExecutionContext) {
  const client = config.clients.get(checkId);
  if (!client?.secret) return failure("not_found", 404);
  const redirect_uri = config.issuer + paths.checkCallback;
  if (url.pathname === paths.check) {
    const state = random();
    const verifier = random();
    const response = await authorize(new URLSearchParams({
      client_id: checkId, redirect_uri, response_type: "code", state, nonce: state,
      scope: [scope.openid, scope.profile, scope.email].join(" "),
      code_challenge_method: "S256", code_challenge: await challenge(verifier),
    }), config);
    return setCookie(response, checkCookie + state, verifier);
  }
  const q = url.searchParams;
  const state = q.get("state") ?? "";
  if (duplicate(q) || !/^[A-Za-z0-9_-]{43}$/.test(state)) return failure("invalid_state");
  const key = checkCookie + state;
  const verifier = cookie(request, key);
  if (!verifier) return failure("invalid_state");
  const failed = () => setCookie(statusPage("failed"), key);
  if (q.has("error") || !q.get("code")) return failed();
  const response = await token(new Request(config.issuer + paths.token, {
    method: "POST", body: new URLSearchParams({
      grant_type: "authorization_code", client_id: checkId, client_secret: client.secret,
      redirect_uri, code: q.get("code")!, code_verifier: verifier,
    }),
  }), config, ctx);
  if (!response.ok) return failed();
  const tokens = await response.json<{ id_token: string; access_token: string }>();
  const id = await verify(config, tokens.id_token, "id", checkId);
  const access = await verify(config, tokens.access_token, "access", checkId);
  if (id.nonce !== state || id.sub !== access.sub) return failed();
  return setCookie(statusPage("ok", !!id.email), key);
}

import { generateKeyPairSync } from "node:crypto";
import { readFileSync } from "node:fs";
import { Miniflare, Response } from "miniflare";
import protocol from "../src/protocol.json" with { type: "json" };

const build = new URL("../.cloudflare/output/v1/workers/default/", import.meta.url);
const config = JSON.parse(readFileSync(new URL("worker.config.json", build)));
const bundle = readFileSync(new URL("bundle/index.js", build), "utf8");
const { privateKey } = generateKeyPairSync("rsa", { modulusLength: protocol.keyBits });
export const issuer = "https://sso.example.test";
export const redirect = "https://git.example.test/oauth/callback?lang=zh";
export const implicit = "https://cam.example.test/post?uin=123&lang=zh";
export const clients = [
  { id: protocol.checkId, secret: "test-only-check-secret", redirect_uris: [issuer + protocol.paths.checkCallback] },
  { id: "git", secret: "test-only-git-secret", redirect_uris: [redirect, redirect + "2"] },
  { id: "hs", secret: "test-only-hs-secret", redirect_uris: [redirect] },
  { id: "cam", response_types: ["id_token"], response_mode: "form_post", redirect_uris: [implicit] },
];
export const app = { app_id: "test-only-id", app_secret: "test-only-app-secret" };
export const profile = {
  union_id: "on_example", name: "测试用户", en_name: "Test", enterprise_email: "tester@example.test",
  email: "personal@example.test", mobile: "+10000000000", avatar_url: "https://example.test/avatar",
};
export const requests = [];
export const bindings = {
  ISSUER: issuer,
  SIGNING_KEY: JSON.stringify(privateKey.export({ format: "jwk" })),
  STATE_SECRET: "test-only-state-secret-000000000000000000000000",
  FEISHU: JSON.stringify(app),
  CLIENTS: JSON.stringify(clients),
};

async function feishu(request) {
  const body = request.method === "POST" ? await request.json() : null;
  requests.push({ url: request.url, method: request.method, headers: request.headers, body });
  if (request.url === protocol.feishu.token) {
    if (body.code === "failure") return Response.json({ code: 100, error_description: "do-not-leak" });
    if (body.code === "wrapped") return Response.json({ code: 0, data: { access_token: "invalid" } });
    return Response.json({ code: 0, access_token: body.code, token_type: "Bearer" });
  }
  if (request.url !== protocol.feishu.userinfo) throw new Error("Unexpected network access");
  const code = request.headers.get("Authorization");
  if (code === "Bearer missing") return Response.json({ code: 0, data: {} });
  if (code === "Bearer unverified") return Response.json({ code: 0, data: { ...profile, enterprise_email: "" } });
  return Response.json({ code: 0, data: profile });
}

export function options(overrides = {}) {
  const values = { ...bindings, ...overrides };
  const env = Object.fromEntries(Object.keys(config.env).map((name) => [name, { type: "text", value: values[name] }]));
  return {
    cf: false, logRequests: false, enableDevRegistry: false, telemetry: { enabled: false },
    workers: [{
      config: {
        name: config.name, compatibilityDate: config.compatibilityDate,
        env, exports: config.exports,
        manifest: { mainModule: "index.js", modules: { "index.js": { type: "esm", contents: bundle } } },
      },
      dev: { outboundService: { type: "fetcher", handler: feishu } },
    }],
  };
}

export function server(overrides) {
  const mf = new Miniflare(options(overrides));
  return {
    mf,
    fetch: (path, init = {}) => mf.dispatchFetch(new URL(path, issuer).href, { redirect: "manual", ...init }),
  };
}

export const cookies = (response) => response.headers.getSetCookie().map((v) => v.split(";")[0]).join("; ");
export const location = (response) => new URL(response.headers.get("location"));
export const authorize = (fetch, params = {}) => fetch(protocol.paths.authorize + "?" + new URLSearchParams({
  client_id: "git", response_type: "code", redirect_uri: redirect,
  state: "downstream", nonce: "random", scope: "openid profile email", ...params,
}));
export const callback = (fetch, response, params = {}) => fetch(protocol.paths.callback + "?" + new URLSearchParams({
  code: "good", state: location(response).searchParams.get("state"), ...params,
}), { headers: { cookie: cookies(response) } });
export const post = (fetch, code, params = {}, headers = {}) => fetch(protocol.paths.token, {
  method: "POST",
  body: new URLSearchParams({
    grant_type: "authorization_code", code, redirect_uri: redirect,
    ...(!headers.Authorization && { client_id: "git", client_secret: clients[1].secret }), ...params,
  }).toString(),
  headers: { "Content-Type": "application/x-www-form-urlencoded", ...headers },
});

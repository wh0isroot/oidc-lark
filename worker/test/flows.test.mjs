import test, { after } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { jwtVerify } from "jose";
import {
  app, authorize, callback, clients, cookies, implicit, issuer, location, post, profile,
  redirect, requests, server,
} from "./harness.mjs";
import protocol from "../src/protocol.json" with { type: "json" };

const { mf, fetch } = server();
after(() => mf.dispose());
const sha = (value) => createHash("sha256").update(value).digest("base64url");
const authCode = async (params, cb) =>
  location(await callback(fetch, await authorize(fetch, params), cb)).searchParams.get("code");
const basic = { Authorization: "Basic " + Buffer.from("git:" + clients[1].secret).toString("base64") };
const bearer = (jwt) => fetch("/userinfo", { headers: { Authorization: "Bearer " + jwt } });

test("discovery, key material, issuer, methods and readiness", async () => {
  const d = await (await fetch(protocol.paths.discovery)).json();
  assert.equal(d.issuer, issuer);
  assert.equal(d.jwks_uri, issuer + "/jwks.json");
  assert.equal(d.authorization_endpoint, issuer + "/authorize");
  assert.deepEqual(d.code_challenge_methods_supported, ["S256"]);
  assert.deepEqual(d.response_types_supported, ["code", "id_token"]);
  const { keys: [key] } = await (await fetch(d.jwks_uri)).json();
  assert.deepEqual(Object.keys(key).sort(), ["alg", "e", "kid", "kty", "n", "use"]);
  assert.equal(key.alg, "RS256");
  assert.equal((await fetch("/readyz")).status, 200);
  assert.equal((await fetch("/healthz")).status, 200);
  assert.equal((await fetch("/token")).status, 405);
  assert.equal((await fetch("/token/")).status, 404);
  assert.equal((await fetch("https://other.example.test/authorize")).status, 400);
});

test("code exchange, forced eviction, concurrent redemption, JWTs and UserInfo", async () => {
  const verifier = randomBytes(32).toString("base64url");
  const a = await authorize(fetch, { code_challenge: sha(verifier), code_challenge_method: "S256" });
  assert.equal(a.status, 302);
  assert.equal(a.headers.get("Cache-Control"), "no-store");
  assert.match(a.headers.get("set-cookie"), /Secure; HttpOnly; SameSite=Lax/);
  assert.equal(location(a).searchParams.get("client_id"), app.app_id);
  assert.equal(location(a).searchParams.get("redirect_uri"), issuer + protocol.paths.callback);
  assert.equal(location(a).searchParams.get("scope"), protocol.feishu.scopes);
  assert.equal(location(a).searchParams.get("state").length, 43);

  const c = await callback(fetch, a);
  assert.match(c.headers.get("set-cookie"), /Max-Age=0/);
  const [access, user] = requests.slice(-2);
  assert.equal(access.url, protocol.feishu.token);
  assert.equal(access.headers.get("Content-Type"), "application/json");
  assert.equal(access.body.client_secret, app.app_secret);
  assert.equal(access.body.redirect_uri, issuer + protocol.paths.callback);
  assert.equal(user.url, protocol.feishu.userinfo);
  assert.equal(user.headers.get("Authorization"), "Bearer good");
  assert.equal(location(c).searchParams.get("state"), "downstream");
  assert.equal(location(c).searchParams.get("lang"), "zh");
  assert.equal(location(c).searchParams.has("id_token"), false);
  const code = location(c).searchParams.get("code");
  assert.match(code, /^[\w-]{43}$/);
  await mf.unsafeEvictDurableObject("oidc-lark", "AuthorizationCode", { name: sha(code) });
  const res = await Promise.all(Array.from({ length: 12 }, () =>
    post(fetch, code, { code_verifier: verifier }, basic)));
  assert.equal(res.filter((r) => r.status === 200).length, 1);
  for (const other of res.filter((r) => r.status !== 200)) {
    assert.equal(other.status, 400);
    assert.deepEqual(await other.json(), { error: "invalid_grant" });
  }
  const tokens = await res.find((r) => r.ok).json();
  assert.equal(tokens.token_type, "Bearer");
  assert.equal(tokens.expires_in, protocol.ttl.access);
  assert.notEqual(tokens.access_token, tokens.id_token);
  const key = (await (await fetch(protocol.paths.jwks)).json()).keys[0];
  const { payload } = await jwtVerify(tokens.id_token, key, { issuer, audience: "git", algorithms: ["RS256"] });
  assert.deepEqual(payload.aud, ["git"]);
  assert.equal(payload.nonce, "random");
  assert.equal(payload.sub, profile.union_id);
  assert.equal(payload.email_verified, true);
  assert.equal(payload.exp - payload.iat, protocol.ttl.id);
  const userinfo = await bearer(tokens.access_token);
  assert.equal(userinfo.status, 200);
  assert.deepEqual(await userinfo.json(), {
    sub: profile.union_id, email: profile.enterprise_email, email_verified: true,
    preferred_username: "tester", name: profile.name, picture: profile.avatar_url,
  });
  assert.equal((await bearer(tokens.id_token)).status, 401);
  assert.equal((await bearer("bad.jwt.value")).status, 401);
  assert.equal((await fetch("/userinfo?access_token=" + tokens.access_token)).status, 401);
});

test("only validated targets receive errors, and implicit clients require form_post and nonce", async () => {
  for (const params of [{ client_id: "unknown" }, { redirect_uri: redirect + "/wrong" }]) {
    const r = await authorize(fetch, params);
    assert.equal(r.status, 400);
    assert.equal(r.headers.has("Location"), false);
  }
  const r = await authorize(fetch, { response_type: "id_token" });
  assert.equal(location(r).searchParams.get("error"), "unsupported_response_type");
  const params = { client_id: "cam", response_type: "id_token", redirect_uri: implicit };
  const f = await authorize(fetch, { ...params, response_mode: "fragment" });
  assert.equal(location(f).searchParams.get("error"), "invalid_request");
  const missing = await authorize(fetch, { ...params, nonce: "" });
  const page = await missing.text();
  assert.match(page, /name="error" value="invalid_request"/);
  assert.doesNotMatch(page, /name="id_token"/);
  const illegal = await post(fetch, "test", { client_id: "cam", client_secret: "" });
  assert.equal(illegal.status, 401);
});

test("implicit form only posts to the registered origin, escapes attributes, and signs the nonce", async () => {
  const a = await authorize(fetch, {
    client_id: "cam", response_type: "id_token", redirect_uri: implicit, state: '"><script>bad()</script>&amp;',
  });
  const c = await callback(fetch, a);
  assert.equal(c.status, 200);
  assert.equal(c.headers.has("Location"), false);
  assert.equal(c.headers.get("X-Frame-Options"), "DENY");
  assert.equal(c.headers.get("Cache-Control"), "no-store");
  const html = await c.text();
  const nonce = html.match(/script nonce="([^"]+)"/)[1];
  assert.ok(c.headers.get("Content-Security-Policy").includes("script-src 'nonce-" + nonce + "'"));
  assert.ok(c.headers.get("Content-Security-Policy").includes("form-action https://cam.example.test"));
  assert.ok(html.includes('method="post" action="https://cam.example.test/post?uin=123&amp;lang=zh"'));
  assert.equal(html.match(/<script/g).length, 1);
  assert.ok(html.includes("&quot;&gt;&lt;script&gt;bad()&lt;/script&gt;&amp;amp;"));
  assert.doesNotMatch(html, /name="error"|name="code"|access_token/);
  const jwt = html.match(/name="id_token" value="([^"]+)"/)[1];
  const key = (await (await fetch(protocol.paths.jwks)).json()).keys[0];
  assert.equal((await jwtVerify(jwt, key, { issuer, audience: "cam" })).payload.nonce, "random");
});

test("missing scope, PKCE downgrade, client authentication and grant binding", async () => {
  for (const params of [{ scope: "email" }, { code_challenge: "abc" }, { code_challenge_method: "S256" }]) {
    assert.ok(location(await authorize(fetch, params)).searchParams.has("error"));
  }
  const code = await authCode();
  assert.equal((await post(fetch, code, { client_secret: "wrong" })).status, 401);
  assert.equal((await post(fetch, code, { client_secret: clients[1].secret }, basic)).status, 401);
  assert.equal((await post(fetch, code, {}, { Authorization: "Basic ???" })).status, 401);
  assert.equal((await post(fetch, code)).status, 200);
  for (const params of [{ client_id: "hs", client_secret: clients[2].secret }, { redirect_uri: redirect + "2" },
    { code_verifier: "v".repeat(43) }]) {
    assert.deepEqual(await (await post(fetch, await authCode(), params)).json(), { error: "invalid_grant" });
  }
  const pkce = { code_challenge: sha("v".repeat(43)), code_challenge_method: "S256" };
  for (const verifier of ["", "z".repeat(43)]) {
    const r = await post(fetch, await authCode(pkce), { code_verifier: verifier });
    assert.deepEqual(await r.json(), { error: "invalid_grant" });
  }
});

test("privacy, scope filtering, personal email and phone opt-in", async () => {
  const code = await authCode({ scope: "openid" });
  const tokens = await (await post(fetch, code)).json();
  assert.deepEqual(await (await bearer(tokens.access_token)).json(), { sub: profile.union_id });
  const a = await authorize(fetch, { scope: "openid email phone" });
  assert.ok(location(a).searchParams.get("scope").includes(protocol.feishu.phone));
  const c = await callback(fetch, a, { code: "unverified" });
  const t = await (await post(fetch, location(c).searchParams.get("code"))).json();
  assert.deepEqual(await (await bearer(t.access_token)).json(), {
    sub: profile.union_id, email: profile.email, email_verified: false, phone_number: profile.mobile,
  });
});

import { test, after } from "node:test";
import assert from "node:assert/strict";
import { SignJWT } from "jose";
import {
  app, authorize, bindings, callback, clients, cookies, issuer, location, options,
  profile, redirect, requests, server,
} from "./harness.mjs";
import protocol from "../src/protocol.json" with { type: "json" };

const { mf, fetch } = server();
after(() => mf.dispose());

test("authentication state is bound to the browser and expires", async () => {
  const first = await authorize(fetch);
  const second = await authorize(fetch);
  const state = location(first).searchParams.get("state");
  const url = protocol.paths.callback + "?code=good&state=" + state;
  for (const cookie of ["", cookies(second), cookies(first) + "x"]) {
    const response = await fetch(url, { headers: { cookie } });
    assert.equal(response.status, 400);
    assert.equal(response.headers.has("Location"), false);
  }
  const jws = await new SignJWT({ client: "git", redirect, flow: "code" })
    .setProtectedHeader({ alg: "HS256", typ: "oidc-state" })
    .setIssuer(issuer).setAudience(app.app_id).setJti("expired")
    .setIssuedAt(1).setExpirationTime(2).sign(new TextEncoder().encode(bindings.STATE_SECRET));
  const [header, payload, mac] = jws.split(".");
  const expired = await fetch(protocol.paths.callback + "?code=good&state=" + mac, {
    headers: { cookie: protocol.cookiePrefix + mac + "=" + header + "." + payload },
  });
  assert.deepEqual(await expired.json(), { error: "invalid_state" });
  assert.equal(requests.length, 0);
  const multi = cookies(first) + "; " + cookies(second);
  assert.ok(location(await fetch(url, { headers: { cookie: multi } })).searchParams.has("code"));
});

test("a revoked client cannot redirect or exchange after configuration reload", async () => {
  const before = requests.length;
  const start = await authorize(fetch);
  try {
    await mf.setOptions(options({ CLIENTS: JSON.stringify(clients.slice(2)) }));
    const response = await callback(fetch, start);
    assert.equal(response.status, 400);
    assert.equal(response.headers.has("Location"), false);
    assert.equal(requests.length, before);
  } finally {
    await mf.setOptions(options());
  }
});

test("no credentials or tokens in error redirects, including Feishu business errors", async () => {
  for (const code of ["failure", "wrapped", "missing"]) {
    const r = await callback(fetch, await authorize(fetch), { code });
    const loc = location(r);
    assert.equal(loc.searchParams.get("error"), "server_error");
    assert.deepEqual([...loc.searchParams.keys()].sort(), ["error", "lang", "state"]);
    assert.doesNotMatch(loc.href, /do-not-leak/);
  }
  const deny = await callback(fetch, await authorize(fetch), { error: "bad", error_description: "private" });
  assert.equal(location(deny).searchParams.get("error"), "access_denied");
  assert.doesNotMatch(location(deny).href, /private/);
});

test("duplicate parameters, oversized input, unknown clients and scope escalation fail closed", async () => {
  const r = await fetch("/authorize?client_id=git&client_id=hs&redirect_uri=" + encodeURIComponent(redirect));
  assert.equal(r.status, 400);
  assert.equal(r.headers.has("Location"), false);
  const bogus = await authorize(fetch, { state: "x".repeat(protocol.maxStateBytes) });
  assert.equal(location(bogus).searchParams.get("error"), "invalid_request");
  for (const body of ["code=1&code=2", "code=" + "a".repeat(protocol.maxTokenBytes)]) {
    const r = await fetch("/token", { method: "POST", body, headers: { "Content-Type": "application/x-www-form-urlencoded" } });
    assert.equal(r.status, 400);
  }
  const a = await authorize(fetch, { scope: "openid offline_access" });
  assert.equal(location(a).searchParams.get("error"), "invalid_scope");
});

test("self-check needs its own cookie, redeems a real grant and returns no identifying data", async () => {
  const a = await fetch("/check");
  const c = await callback(fetch, a);
  assert.equal(location(c).pathname, protocol.paths.checkCallback);
  assert.equal((await fetch(location(c))).status, 400);
  const init = { headers: { cookie: cookies(a) } };
  const done = await fetch(location(c), init);
  const html = await done.text();
  assert.equal(done.status, 200);
  assert.match(html, /登录验证通过/);
  for (const value of [profile.name, profile.enterprise_email, profile.union_id, "access_token", "id_token"]) {
    assert.ok(!html.includes(value));
  }
  assert.equal((await fetch(location(c), init)).status, 400);
});

test("invalid static registration never opens a default login or changes another client's flow", async () => {
  for (const candidate of [
    { ...clients[1], secret: "" },
    { ...clients[1], redirect_uris: ["javascript:alert(1)"] },
    { ...clients[1], redirect_uris: ["https://evil.example/#x"] },
    { ...clients[1], redirect_uris: ["https://good.example/?code=shadow"] },
    { ...clients[3], response_mode: "fragment" },
    { ...clients[3], secret: "forbidden" },
    { ...clients[0], redirect_uris: [redirect] },
    clients[2],
  ]) {
    await mf.setOptions(options({ CLIENTS: JSON.stringify([clients[2], candidate]) }));
    const r = await authorize(fetch);
    assert.equal(r.status, 500);
    assert.equal(r.headers.has("Location"), false);
  }
  await mf.setOptions(options({ CLIENTS: JSON.stringify([clients[1]]) }));
  assert.equal((await fetch("/check")).status, 404);
  assert.equal(location(await fetch("/")).pathname, protocol.paths.discovery);
});

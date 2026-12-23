import { strict as assert } from "node:assert";
import { createPublicKey } from "node:crypto";
import { readFileSync } from "node:fs";
import protocol from "../src/protocol.json" with { type: "json" };

const config = JSON.parse(readFileSync(new URL("../.cloudflare/output/v1/workers/default/worker.config.json", import.meta.url)));
const origin = config.env.ISSUER.value;
const { paths, checkId } = protocol;
async function probe(path, status, init) {
  const response = await fetch(new URL(path, origin), {
    redirect: "manual", signal: AbortSignal.timeout(20000), ...init,
  });
  assert.equal(response.status, status, path.split("?")[0] + " returned " + response.status);
  assert.match(response.headers.get("cache-control"), /no-store/);
  if (status >= 400) assert.equal(response.headers.has("location"), false);
  console.log(status, path.split("?")[0]);
  return response;
}
const discovery = await (await probe(paths.discovery, 200)).json();
assert.equal(discovery.issuer, origin);
assert.equal(discovery.jwks_uri, origin + paths.jwks);
assert.equal(discovery.token_endpoint, origin + paths.token);
assert.equal(discovery.userinfo_endpoint, origin + paths.userinfo);
assert.equal(discovery.authorization_endpoint, origin + paths.authorize);
const { keys: [key] } = await (await probe(paths.jwks, 200)).json();
assert.deepEqual(Object.keys(key).sort(), ["alg", "e", "kid", "kty", "n", "use"]);
assert.equal(key.alg, protocol.alg);
assert.ok(createPublicKey({ key, format: "jwk" }).asymmetricKeyDetails.modulusLength >= protocol.keyBits);
await probe(paths.health, 200);
await probe(paths.ready, 200);
await probe(paths.userinfo, 401);
await probe(paths.token, 405);
await probe(paths.token, 401, { method: "POST", body: new URLSearchParams({ grant_type: "authorization_code" }) });
await probe(paths.callback + "?state=invalid&code=bogus", 400);
await probe(paths.authorize + "?client_id=unregistered", 400);
await probe(paths.authorize + "?" + new URLSearchParams({
  client_id: checkId, redirect_uri: origin + paths.checkCallback + "/extra", response_type: "code",
}), 400);
await probe(paths.jwks + "/extra", 404);
const check = await fetch(origin + paths.check, { redirect: "manual", signal: AbortSignal.timeout(20000) });
if (check.status === 404) {
  console.log("Self-check disabled");
} else {
  assert.equal(check.status, 302);
  const target = new URL(check.headers.get("location"));
  assert.equal(target.origin + target.pathname, protocol.feishu.authorize);
  assert.equal(target.searchParams.get("redirect_uri"), origin + paths.callback);
  const cookie = check.headers.getSetCookie().map((v) => v.split(";")[0]).join("; ");
  const response = await probe(paths.callback + "?" + new URLSearchParams({
    state: target.searchParams.get("state"), error: "access_denied",
  }), 302, { headers: { cookie } });
  const denied = new URL(response.headers.get("location"));
  assert.equal(denied.origin + denied.pathname, origin + paths.checkCallback);
  assert.equal(denied.searchParams.get("error"), "access_denied");
  assert.equal(denied.searchParams.has("code"), false);
  assert.equal(denied.searchParams.has("id_token"), false);
  await probe(denied.pathname + denied.search, 400, { headers: { cookie } });
}

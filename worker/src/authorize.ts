import { jwtVerify, SignJWT } from "jose";
import { allows, type Config, type Flow } from "./config";
import { issue } from "./code";
import { authorizeURL, exchange } from "./feishu";
import { cookie, duplicate, failure, random, redirect, setCookie } from "./http";
import { sign } from "./token";
import protocol from "./protocol.json";

interface Login {
  client: string;
  redirect: string;
  flow: Flow;
  state: string;
  nonce: string;
  scopes: string[];
  pkce: string;
}

type Destination = Pick<Login, "flow" | "redirect" | "state">;

// The skeleton is rendered by Go's html/template at build time. Only write
// values to predeclared attributes, never insert HTML or interpolate scripts.
// HTMLRewriter escapes double quotes but leaves character references intact.
function attribute(value: string) {
  return value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;").replaceAll("'", "&#39;");
}

function deliver(dst: Destination, fields: Record<string, string>) {
  if (dst.state) fields.state = dst.state;
  const target = new URL(dst.redirect);
  if (dst.flow === "code") {
    for (const [key, value] of Object.entries(fields)) target.searchParams.set(key, value);
    return redirect(target);
  }
  const nonce = random(protocol.nonceBytes);
  const page = new Response(protocol.form, {
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; " +
        "script-src 'nonce-" + nonce + "'; form-action " + target.origin,
    },
  });
  return new HTMLRewriter()
    .on("form", { element(el) { el.setAttribute("action", attribute(dst.redirect)); } })
    .on("script", { element(el) { el.setAttribute("nonce", nonce); } })
    .on("input", { element(el) {
      const name = el.getAttribute("name");
      if (name && Object.hasOwn(fields, name)) el.setAttribute("value", attribute(fields[name]));
      else el.remove();
    } })
    .transform(page);
}

export async function authorize(q: URLSearchParams, config: Config) {
  if (duplicate(q)) return failure("invalid_request");
  const client = config.clients.get(q.get("client_id") ?? "");
  if (!client) return failure("invalid_client");
  const uri = q.get("redirect_uri") ?? "";
  if (!client.redirect_uris.includes(uri)) return failure("invalid_request");

  const state = q.get("state") ?? "";
  const dst: Destination = { state, redirect: uri, flow: "code" };
  const flow = q.get("response_type") ?? "";
  if (!allows(client, flow)) return deliver(dst, { error: "unsupported_response_type" });
  const mode = flow === "code" ? "query" : "form_post";
  if (q.has("response_mode") && q.get("response_mode") !== mode) {
    return deliver(dst, { error: "invalid_request" });
  }
  dst.flow = flow;
  const scopes = (q.get("scope") ?? "").trim().split(/\s+/);
  if (!scopes.includes(protocol.scope.openid) ||
      !scopes.every((s) => protocol.discovery.scopes_supported.includes(s))) {
    return deliver(dst, { error: "invalid_scope" });
  }
  const nonce = q.get("nonce") ?? "";
  if (flow === "id_token" && !nonce) return deliver(dst, { error: "invalid_request" });
  const pkce = q.get("code_challenge") ?? "";
  if (q.has("code_challenge") || q.has("code_challenge_method")) {
    if (flow !== "code" || q.get("code_challenge_method") !== "S256" ||
        !/^[A-Za-z0-9_-]{43}$/.test(pkce)) return deliver(dst, { error: "invalid_request" });
  }

  // Split a signed JWS across a browser-bound HttpOnly cookie and the short
  // state value echoed by Feishu. Separate cookie names allow parallel tabs.
  const login: Login = { ...dst, client: client.id, nonce, scopes, pkce };
  const jws = await new SignJWT({ ...login })
    .setProtectedHeader({ alg: "HS256", typ: "oidc-state" })
    .setIssuer(config.issuer).setAudience(config.app.app_id).setJti(random())
    .setIssuedAt().setExpirationTime(Math.floor(Date.now() / 1000) + protocol.ttl.state)
    .sign(config.stateKey);
  const [header, payload, mac] = jws.split(".");
  const value = header + "." + payload;
  if (value.length > protocol.maxStateBytes) return deliver(dst, { error: "invalid_request" });
  return setCookie(redirect(authorizeURL(config, mac, scopes)), protocol.cookiePrefix + mac, value);
}

export async function callback(request: Request, q: URLSearchParams, config: Config, ctx: ExecutionContext) {
  const mac = q.get("state") ?? "";
  if (duplicate(q) || !/^[A-Za-z0-9_-]{43}$/.test(mac)) return failure("invalid_state");
  const key = protocol.cookiePrefix + mac;
  const value = cookie(request, key);
  if (!value) return failure("invalid_state");
  let login: Login;
  try {
    const { payload } = await jwtVerify<Login>(value + "." + mac, config.stateKey, {
      issuer: config.issuer, audience: config.app.app_id, typ: "oidc-state",
      algorithms: ["HS256"], requiredClaims: ["exp", "iat", "jti"],
    });
    login = payload;
  } catch {
    return failure("invalid_state");
  }

  // Recheck the current registration before every callback, including errors.
  const client = config.clients.get(login.client);
  if (!client || !client.redirect_uris.includes(login.redirect) || !allows(client, login.flow)) {
    return failure("invalid_client");
  }
  const done = (fields: Record<string, string>) => setCookie(deliver(login, fields), key);
  if (q.has("error")) return done({ error: "access_denied" });
  const code = q.get("code");
  if (!code) return done({ error: "invalid_request" });
  try {
    const claims = await exchange(config, code, login.scopes);
    if (login.flow === "id_token") {
      return done({ id_token: await sign(config, claims, client.id, "id", login.nonce) });
    }
    const { redirect, scopes, nonce, pkce } = login;
    return done({ code: await issue(ctx, { client: client.id, redirect, scopes, nonce, pkce, claims }) });
  } catch {
    console.error({ event: "oidc_callback_failed" });
    return done({ error: "server_error" });
  }
}

import { jwtVerify, SignJWT } from "jose";
import { allows, type Config } from "./config";
import { redeem } from "./code";
import type { Claims } from "./feishu";
import { boundedText, duplicate, equalSecret, failure } from "./http";
import protocol from "./protocol.json";

const { alg, kid, ttl } = protocol;

export function publicKey(config: Config) {
  const { n, e } = config.signingKey;
  return { kty: "RSA", n, e, alg, kid, use: "sig" };
}

export function sign(config: Config, claims: Claims, client: string, kind: "access" | "id", nonce: string) {
  const now = Math.floor(Date.now() / 1000);
  return new SignJWT({ ...claims, nonce: kind === "id" && nonce ? nonce : undefined })
    .setProtectedHeader({ alg, kid, typ: kind === "access" ? "at+jwt" : "JWT" })
    .setIssuer(config.issuer).setAudience([client])
    .setIssuedAt(now).setNotBefore(now).setExpirationTime(now + ttl[kind])
    .sign(config.signingKey);
}

export async function verify(config: Config, value: string, kind: "access" | "id", client?: string) {
  const { payload, protectedHeader } = await jwtVerify<Claims & { nonce?: string }>(value, publicKey(config), {
    issuer: config.issuer, algorithms: [alg], typ: kind === "access" ? "at+jwt" : "JWT",
    audience: client ?? Array.from(config.clients.keys()), requiredClaims: ["sub", "iat", "nbf", "exp"],
  });
  if (protectedHeader.kid !== kid || !payload.sub) throw new Error("Invalid JWT");
  return payload;
}

function credentials(header: string | null, form: URLSearchParams) {
  if (!header) return [form.get("client_id"), form.get("client_secret")];
  if (form.has("client_secret") || !/^Basic [A-Za-z0-9+/]+=*$/i.test(header)) return [];
  const basic = atob(header.slice(6));
  const split = basic.indexOf(":");
  if (split < 1) return [];
  const decode = (v: string) => decodeURIComponent(v.replace(/\+/g, " "));
  const id = decode(basic.slice(0, split));
  if (form.has("client_id") && form.get("client_id") !== id) return [];
  return [id, decode(basic.slice(split + 1))];
}

export async function token(request: Request, config: Config, ctx: ExecutionContext) {
  if (request.headers.get("Content-Type")?.split(";")[0].trim().toLowerCase() !==
      "application/x-www-form-urlencoded") return failure("invalid_request");
  let form: URLSearchParams;
  try {
    form = new URLSearchParams(await boundedText(request, protocol.maxTokenBytes));
    if (duplicate(form)) return failure("invalid_request");
  } catch {
    return failure("invalid_request");
  }
  if (form.get("grant_type") !== "authorization_code") return failure("unsupported_grant_type");

  const unauthorized = () => failure("invalid_client", 401, { "WWW-Authenticate": 'Basic realm="token"' });
  let auth;
  try {
    auth = credentials(request.headers.get("Authorization"), form);
  } catch {
    return unauthorized();
  }
  const [id, secret] = auth;
  const client = id && config.clients.get(id);
  if (!client || !allows(client, "code") || !client.secret || !secret ||
      !await equalSecret(client.secret, secret)) return unauthorized();
  const code = form.get("code");
  const uri = form.get("redirect_uri");
  if (!code || !uri) return failure("invalid_request");
  if (!client.redirect_uris.includes(uri)) return failure("invalid_grant");
  const grant = await redeem(ctx, code, client.id, uri, form.get("code_verifier") ?? "");
  if (!grant) return failure("invalid_grant");
  const [access_token, id_token] = await Promise.all([
    sign(config, grant.claims, client.id, "access", ""),
    sign(config, grant.claims, client.id, "id", grant.nonce),
  ]);
  return Response.json({
    access_token, id_token, token_type: "Bearer", expires_in: ttl.access, scope: grant.scopes.join(" "),
  });
}

export async function userinfo(request: Request, config: Config) {
  const bearer = /^Bearer +([^\s]+)$/i.exec(request.headers.get("Authorization") ?? "");
  const invalid = () => failure("invalid_token", 401, { "WWW-Authenticate": 'Bearer error="invalid_token"' });
  if (!bearer) return invalid();
  try {
    const { sub, name, preferred_username, email, email_verified, picture, phone_number } =
      await verify(config, bearer[1], "access");
    return Response.json({ sub, name, preferred_username, email, email_verified, picture, phone_number });
  } catch {
    return invalid();
  }
}

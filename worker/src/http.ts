import { base64url } from "jose";
import protocol from "./protocol.json";

export const bytes = (text: string) => new TextEncoder().encode(text);
export const random = (size = protocol.codeBytes) =>
  base64url.encode(crypto.getRandomValues(new Uint8Array(size)));
export const digest = async (value: string) => crypto.subtle.digest("SHA-256", bytes(value));
export const challenge = async (value: string) => base64url.encode(new Uint8Array(await digest(value)));

export async function equalSecret(a: string, b: string) {
  const [left, right] = await Promise.all([digest(a), digest(b)]);
  return crypto.subtle.timingSafeEqual(left, right);
}

export async function boundedText(input: Request | Response, limit: number): Promise<string> {
  if (!input.body || Number(input.headers.get("content-length")) > limit) {
    throw new Error("Missing or oversized body");
  }
  const reader = input.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let text = "";
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return text + decoder.decode();
    limit -= value.byteLength;
    if (limit < 0) {
      await reader.cancel();
      throw new Error("Oversized body");
    }
    text += decoder.decode(value, { stream: true });
  }
}

export function duplicate(params: URLSearchParams): boolean {
  const keys = new Set<string>();
  for (const key of params.keys()) {
    if (keys.has(key)) return true;
    keys.add(key);
  }
  return false;
}

export function failure(error: string, status = 400, headers?: HeadersInit) {
  return Response.json({ error }, { status, headers });
}

export function redirect(url: URL) {
  return new Response(null, { status: 302, headers: { Location: url.href } });
}

export function cookie(request: Request, name: string) {
  const prefix = name + "=";
  return request.headers.get("cookie")?.split(";").map((c) => c.trim())
    .find((c) => c.startsWith(prefix))?.slice(prefix.length);
}

export function setCookie(response: Response, name: string, value = "") {
  const ttl = value ? protocol.ttl.state : 0;
  response.headers.append("Set-Cookie", name + "=" + value +
    "; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=" + ttl);
  return response;
}

export function protect(response: Response) {
  const h = response.headers;
  h.set("Cache-Control", "no-store");
  h.set("Pragma", "no-cache");
  h.set("Referrer-Policy", "no-referrer");
  h.set("X-Content-Type-Options", "nosniff");
  h.set("X-Frame-Options", "DENY");
  if (!h.has("Content-Security-Policy")) h.set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'");
  return response;
}

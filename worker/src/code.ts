import { DurableObject } from "cloudflare:workers";
import { base64url, CompactEncrypt, compactDecrypt } from "jose";
import { bytes, challenge, random } from "./http";
import type { Claims } from "./feishu";
import protocol from "./protocol.json";

interface Grant {
  client: string;
  redirect: string;
  scopes: string[];
  nonce: string;
  pkce: string;
  claims: Claims;
}

interface Entry {
  ciphertext: string;
  expires: number;
}

// One object per code. Its name is a digest, and it never receives the code
// itself (the decryption key) or the user's plaintext profile.
export class AuthorizationCode extends DurableObject {
  async issue(ciphertext: string) {
    const expires = Date.now() + protocol.ttl.code * 1000;
    await this.ctx.storage.setAlarm(expires);
    this.ctx.storage.kv.put("grant", { ciphertext, expires });
  }

  consume(): string | null {
    const storage = this.ctx.storage;
    return storage.transactionSync(() => {
      const entry = storage.kv.get<Entry>("grant");
      if (!entry) return null;
      storage.kv.delete("grant");
      return entry.expires > Date.now() ? entry.ciphertext : null;
    });
  }

  async alarm() {
    await this.ctx.storage.deleteAll();
  }
}

export async function issue(ctx: ExecutionContext, grant: Grant) {
  const code = random();
  const ciphertext = await new CompactEncrypt(bytes(JSON.stringify(grant)))
    .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
    .encrypt(base64url.decode(code));
  await ctx.exports.AuthorizationCode.getByName(await challenge(code)).issue(ciphertext);
  return code;
}

export async function redeem(ctx: ExecutionContext, code: string, client: string, redirect: string, verifier: string) {
  if (!/^[A-Za-z0-9_-]{43}$/.test(code)) return null;
  const ciphertext = await ctx.exports.AuthorizationCode.getByName(await challenge(code)).consume();
  if (!ciphertext) return null;
  const { plaintext } = await compactDecrypt(ciphertext, base64url.decode(code), {
    keyManagementAlgorithms: ["dir"], contentEncryptionAlgorithms: ["A256GCM"],
  });
  const grant: Grant = JSON.parse(new TextDecoder().decode(plaintext));
  if (grant.client !== client || grant.redirect !== redirect) return null;
  if (grant.pkce) {
    if (!/^[A-Za-z0-9._~-]{43,128}$/.test(verifier) || await challenge(verifier) !== grant.pkce) return null;
  } else if (verifier) return null;
  return grant;
}

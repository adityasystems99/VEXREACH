/**
 * Console sign-in.
 *
 * One shared access key (VEXREACH_CONSOLE_ACCESS_KEY, at least 16 characters) unlocks
 * the console. A correct key gets a session cookie: `<expiry>.<HMAC-SHA256(key, expiry)>`.
 * The cookie is httpOnly, so page scripts can't read it, and it lasts 12 hours. It
 * carries no secret: it can't be turned back into the key, and changing the key
 * invalidates every session at once.
 *
 * Modes:
 *   on            the key is set and long enough: every page needs a session.
 *   off           no key, not on Vercel: the console stays open, as before (localhost use).
 *   misconfigured the key is too short, or it is missing on a Vercel deployment: the
 *                 console stays locked (fail closed) and /login says what to set.
 *
 * Uses node:crypto only, with no next/headers, so the Node.js middleware can import it.
 */
import { createHash, createHmac, timingSafeEqual } from "node:crypto";

export const SESSION_COOKIE = "vx_console_session";
export const SESSION_TTL_SECONDS = 12 * 60 * 60;
export const MIN_KEY_LENGTH = 16;

export type AuthMode = "on" | "off" | "misconfigured";

function configuredKey(): string {
  return (process.env.VEXREACH_CONSOLE_ACCESS_KEY ?? "").trim();
}

export function authMode(): AuthMode {
  const key = configuredKey();
  if (key.length >= MIN_KEY_LENGTH) return "on";
  if (key.length > 0) return "misconfigured";
  return process.env.VERCEL ? "misconfigured" : "off";
}

function sign(key: string, exp: number): string {
  return createHmac("sha256", key).update(`vexreach-console/session/v1/${exp}`).digest("base64url");
}

export function issueSession(now = Date.now()): { value: string; maxAge: number } {
  const exp = Math.floor(now / 1000) + SESSION_TTL_SECONDS;
  return { value: `${exp}.${sign(configuredKey(), exp)}`, maxAge: SESSION_TTL_SECONDS };
}

export function verifySession(value: string | undefined, now = Date.now()): boolean {
  if (!value || authMode() !== "on") return false;
  const m = /^(\d{1,12})\.([A-Za-z0-9_-]{43})$/.exec(value);
  if (!m) return false;
  const exp = Number(m[1]);
  const nowS = Math.floor(now / 1000);
  if (exp <= nowS || exp > nowS + SESSION_TTL_SECONDS + 60) return false;
  const expected = Buffer.from(sign(configuredKey(), exp));
  const got = Buffer.from(m[2]);
  return got.length === expected.length && timingSafeEqual(got, expected);
}

/** Constant-time comparison: both sides are hashed to the same length first. */
export function keyMatches(input: string): boolean {
  if (authMode() !== "on") return false;
  const a = createHash("sha256").update(input.trim()).digest();
  const b = createHash("sha256").update(configuredKey()).digest();
  return timingSafeEqual(a, b);
}

/** Only same-origin relative paths; anything else (//host, /\host, absolute URLs) becomes "/". */
export function safeNext(raw: unknown): string {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 2048) return "/";
  if (!raw.startsWith("/") || raw.startsWith("//") || raw.startsWith("/\\")) return "/";
  if (/[\u0000-\u001f\\]/.test(raw)) return "/";
  if (raw === "/login" || raw.startsWith("/login?") || raw.startsWith("/login/")) return "/";
  return raw;
}

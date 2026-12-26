"use server";

import { cookies, headers } from "next/headers";
import { redirect } from "next/navigation";
import { SESSION_COOKIE, authMode, issueSession, keyMatches, safeNext } from "@/lib/session";

export type LoginState = { error?: string };

// Best-effort throttle, kept in this server instance's memory. Serverless platforms run
// several instances, so the real defence is a long random key (at least 16 characters).
const WINDOW_MS = 10 * 60_000;
const MAX_FAILURES = 8;
const failures = new Map<string, { count: number; until: number }>();

function clientId(h: Headers): string {
  const forwarded = h.get("x-forwarded-for")?.split(",")[0]?.trim();
  return (forwarded || h.get("x-real-ip") || "local").slice(0, 64);
}

export async function signIn(_prev: LoginState, form: FormData): Promise<LoginState> {
  if (authMode() !== "on") {
    return { error: "Sign-in isn't available: the server has no valid access key." };
  }
  const key = form.get("key");
  if (typeof key !== "string" || key.trim().length === 0) return { error: "Enter the access key." };

  const h = await headers();
  const who = clientId(h);
  const now = Date.now();
  const record = failures.get(who);
  const active = record && record.until > now ? record : undefined;
  if (active && active.count >= MAX_FAILURES) {
    return { error: "Too many attempts. Wait ten minutes and try again." };
  }

  if (key.length > 512 || !keyMatches(key)) {
    if (failures.size > 5000) failures.clear();
    failures.set(who, active ? { count: active.count + 1, until: active.until } : { count: 1, until: now + WINDOW_MS });
    await new Promise((resolve) => setTimeout(resolve, 450));
    return { error: "That access key isn't right." };
  }

  failures.delete(who);
  const { value, maxAge } = issueSession(now);
  const secure = h.get("x-forwarded-proto") === "https" || Boolean(process.env.VERCEL);
  (await cookies()).set(SESSION_COOKIE, value, { httpOnly: true, sameSite: "lax", secure, path: "/", maxAge });
  redirect(safeNext(form.get("next")));
}

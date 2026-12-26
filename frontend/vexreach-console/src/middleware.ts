/**
 * Two gates, in order.
 *
 * 1. Host allowlist (DNS-rebinding guard). A malicious site can rebind its own
 *    hostname to 127.0.0.1 and then drive a localhost console from the victim's
 *    browser. Next's server-action check compares Origin with Host and cannot catch
 *    this, because the attacker's name appears in both. A browser cannot forge the
 *    Host header, so only requests for an allowed hostname are served.
 *    Allowed: localhost, 127.0.0.1, ::1, Vercel's own deployment hostnames when
 *    present, and anything in VEXREACH_CONSOLE_ALLOWED_HOSTS (comma-separated
 *    hostnames, no ports). "*" turns the check off, e.g. behind a proxy that
 *    already validates Host.
 *
 * 2. Sign-in (see lib/session.ts). With an access key configured, every page except
 *    /login needs a valid session cookie. GET/HEAD requests are sent to /login, and
 *    anything else (server-action POSTs) gets 401. Without a key the console stays
 *    open on a local machine but locked on Vercel.
 */
import { NextResponse, type NextRequest } from "next/server";
import { SESSION_COOKIE, authMode, safeNext, verifySession } from "@/lib/session";

export const config = {
  runtime: "nodejs",
  matcher: ["/((?!_next/static|_next/image|livez).*)"],
};

const ALWAYS = ["localhost", "127.0.0.1", "::1"];
const VERCEL_VARS = ["VERCEL_URL", "VERCEL_BRANCH_URL", "VERCEL_PROJECT_PRODUCTION_URL"];

function hostnameOf(host: string): string {
  const h = host.trim().toLowerCase();
  if (h.startsWith("[")) return h.slice(1, h.indexOf("]") > 0 ? h.indexOf("]") : undefined);
  const colon = h.lastIndexOf(":");
  return colon > 0 && h.indexOf(":") === colon ? h.slice(0, colon) : h;
}

function allowedHosts(): Set<string> | "any" {
  const configured = (process.env.VEXREACH_CONSOLE_ALLOWED_HOSTS ?? "")
    .split(",")
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);
  if (configured.includes("*")) return "any";
  const vercel = VERCEL_VARS.map((v) => process.env[v]?.trim()).filter((v): v is string => Boolean(v));
  return new Set([...ALWAYS, ...configured, ...vercel].map(hostnameOf));
}

function hostAllowed(req: NextRequest): boolean {
  const allowed = allowedHosts();
  if (allowed === "any") return true;
  const host = req.headers.get("host");
  return Boolean(host && allowed.has(hostnameOf(host)));
}

// Redirect on the host the browser actually used (already checked by the allowlist),
// not on Next's own idea of the server URL, which can differ (e.g. localhost vs 127.0.0.1).
function redirectTo(req: NextRequest, location: string): NextResponse {
  const host = req.headers.get("host") ?? req.nextUrl.host;
  const forwarded = req.headers.get("x-forwarded-proto")?.split(",")[0]?.trim();
  const proto = forwarded === "https" || forwarded === "http" ? forwarded : req.nextUrl.protocol.replace(":", "");
  const res = NextResponse.redirect(new URL(location, `${proto}://${host}`));
  res.headers.set("cache-control", "no-store");
  return res;
}

const text = (body: string, status: number) =>
  new NextResponse(body, {
    status,
    headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
  });

function signInGate(req: NextRequest): NextResponse {
  const mode = authMode();
  if (mode === "off") return NextResponse.next();

  const { pathname, search } = req.nextUrl;
  const isRead = req.method === "GET" || req.method === "HEAD";
  const signedIn = verifySession(req.cookies.get(SESSION_COOKIE)?.value);

  if (pathname === "/login") {
    if (signedIn && isRead) {
      return redirectTo(req, safeNext(req.nextUrl.searchParams.get("next")));
    }
    return NextResponse.next();
  }
  if (signedIn) return NextResponse.next();
  if (isRead) {
    const next = safeNext(pathname + search);
    return redirectTo(req, next === "/" ? "/login" : `/login?next=${encodeURIComponent(next)}`);
  }
  return text("Sign in to the console first.\n", 401);
}

export function middleware(req: NextRequest) {
  if (!hostAllowed(req)) {
    return text("Host not allowed. Add this hostname to VEXREACH_CONSOLE_ALLOWED_HOSTS on the console server.\n", 421);
  }
  return signInGate(req);
}

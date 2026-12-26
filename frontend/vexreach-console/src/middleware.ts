/**
 * Host allowlist (DNS-rebinding guard).
 *
 * The console has no login: whoever can load it reads with the viewer token and,
 * when writes are enabled, starts scans with the operator token. A malicious site
 * can rebind its own hostname to 127.0.0.1 and then drive a localhost console from
 * the victim's browser. Next's server-action check compares Origin with Host and
 * cannot catch this, because the attacker's name appears in both. A browser cannot
 * forge the Host header, so only requests for an allowed hostname are served.
 *
 * Allowed: localhost, 127.0.0.1, ::1, Vercel's own deployment hostnames when
 * present, and anything in VEXREACH_CONSOLE_ALLOWED_HOSTS (comma-separated
 * hostnames, no ports). "*" turns the check off, e.g. behind a proxy that
 * already validates Host.
 */
import { NextResponse, type NextRequest } from "next/server";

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

export function middleware(req: NextRequest) {
  const allowed = allowedHosts();
  if (allowed === "any") return NextResponse.next();
  const host = req.headers.get("host");
  if (host && allowed.has(hostnameOf(host))) return NextResponse.next();
  return new NextResponse(
    "Host not allowed. Add this hostname to VEXREACH_CONSOLE_ALLOWED_HOSTS on the console server.\n",
    { status: 421, headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" } },
  );
}

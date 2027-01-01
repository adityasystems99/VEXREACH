/**
 * Same-origin, read-only proxy from the browser to the VEXReach FastAPI backend.
 *
 * - The backend URL and the optional API token are read on the server only
 *   (VEXREACH_API_BASE_URL, VEXREACH_API_TOKEN), so a token never reaches the
 *   browser bundle and the browser needs no CORS access to the API.
 * - Only GET, only an allowlist of read endpoints, only numeric limit/offset.
 * - No redirects are followed, the call is time-bounded and the body size-bounded.
 */
import { NextResponse, type NextRequest } from "next/server";

export const dynamic = "force-dynamic";

const ID = "[A-Za-z0-9][A-Za-z0-9._:-]{0,127}";
const ALLOWED_PATHS: readonly RegExp[] = [
  /^healthz$/,
  /^readyz$/,
  /^api\/v1\/integrations$/,
  /^api\/v1\/assessments$/,
  new RegExp(`^api/v1/assessments/${ID}/vulnerabilities$`),
  new RegExp(`^api/v1/assessments/${ID}/policy-evaluation$`),
];
const ALLOWED_QUERY = new Set(["limit", "offset"]);
const MAX_BODY_BYTES = 2_000_000;
const TIMEOUT_MS = 5_000;

function backendBase(): URL | null {
  const raw = (
    process.env.VEXREACH_API_BASE_URL ||
    process.env.NEXT_PUBLIC_VEXREACH_API_BASE_URL ||
    ""
  ).trim();
  if (!raw) return null;
  try {
    const url = new URL(raw.endsWith("/") ? raw : `${raw}/`);
    return url.protocol === "http:" || url.protocol === "https:" ? url : null;
  } catch {
    return null;
  }
}

function json(status: number, body: Record<string, string>, backend?: string) {
  const headers: Record<string, string> = { "cache-control": "no-store" };
  if (backend) headers["x-vexreach-backend"] = backend;
  return NextResponse.json(body, { status, headers });
}

export async function GET(
  req: NextRequest,
  ctx: { params: Promise<{ path: string[] }> },
) {
  const { path } = await ctx.params;
  const joined = path.join("/");
  if (!ALLOWED_PATHS.some((re) => re.test(joined))) {
    return json(404, { error_code: "PATH_NOT_ALLOWED" });
  }

  const base = backendBase();
  if (!base) {
    return json(503, { error_code: "BACKEND_NOT_CONFIGURED" });
  }

  const target = new URL(path.map(encodeURIComponent).join("/"), base);
  for (const [key, value] of req.nextUrl.searchParams) {
    if (ALLOWED_QUERY.has(key) && /^\d{1,4}$/.test(value)) {
      target.searchParams.set(key, value);
    }
  }

  const headers: Record<string, string> = { Accept: "application/json" };
  const token = process.env.VEXREACH_API_TOKEN?.trim();
  if (token) headers.Authorization = `Bearer ${token}`;

  try {
    const res = await fetch(target, {
      headers,
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    const body = await res.text();
    if (body.length > MAX_BODY_BYTES) {
      return json(502, { error_code: "BACKEND_RESPONSE_TOO_LARGE" }, base.origin);
    }
    return new NextResponse(body, {
      status: res.status,
      headers: {
        "content-type": res.headers.get("content-type") ?? "application/json",
        "cache-control": "no-store",
        "x-vexreach-backend": base.origin,
      },
    });
  } catch {
    return json(502, { error_code: "BACKEND_UNREACHABLE" }, base.origin);
  }
}

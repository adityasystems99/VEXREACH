/**
 * Server-side client for the VEXReach FastAPI backend.
 *
 * Imported only by server components, route handlers and server actions, so the
 * backend URL and API tokens are read from the server environment per request and
 * never reach the browser bundle. Every call is time-bounded, size-bounded and
 * refuses redirects.
 */

const TIMEOUT_MS = 8_000;
const MAX_BODY_BYTES = 5_000_000;

/** Assessment / job identifiers as the backend issues them. Rejects "..", slashes, etc. */
const SAFE_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

export function isSafeId(value: string): boolean {
  return SAFE_ID.test(value);
}

/** Decode a route segment into a backend id, or null if it is malformed or unsafe. */
export function routeId(raw: string): string | null {
  let id: string;
  try {
    id = decodeURIComponent(raw);
  } catch {
    return null;
  }
  return isSafeId(id) ? id : null;
}

export type ApiFailureReason = "not_configured" | "unreachable" | "too_large" | "http";

export type ApiResult<T> =
  | { ok: true; status: number; data: T }
  | { ok: false; reason: ApiFailureReason; status?: number; message: string; body?: unknown };

export function backendBase(): URL | null {
  const raw = (process.env.VEXREACH_API_BASE_URL ?? "").trim();
  if (!raw) return null;
  try {
    const url = new URL(raw.endsWith("/") ? raw : `${raw}/`);
    return url.protocol === "http:" || url.protocol === "https:" ? url : null;
  } catch {
    return null;
  }
}

export function writesEnabled(): boolean {
  return (process.env.VEXREACH_CONSOLE_ENABLE_WRITES ?? "").trim().toLowerCase() === "true";
}

/**
 * Backend messages are shown to every console visitor, who may not be trusted with
 * server internals: drop an " at <absolute path>" suffix and mask remaining paths.
 *
 * Masked, in this order:
 * - an absolute path in quotes, spaces included, up to the closing quote or to ": " (the
 *   message going on: a Windows name cannot hold ":"). Python quotes paths in f-strings with
 *   '...' and in OSError text with repr() (doubled backslashes; "..." when the path holds a ');
 * - an unquoted Windows path with backslashes (drive, UNC, or a \\?\ or \\.\ prefix) through
 *   its last backslash before a character no Windows path holds (: * ? " < > |), so folders
 *   with spaces are covered; its last name stops at a space or quote;
 * - an unquoted path with forward slashes (C:/..., or POSIX with two or more segments), up to
 *   the first space or quote.
 * Relative paths and one-segment ones ("/healthz", "and/or") are left alone. Every pattern
 * runs in linear time: messages can be up to MAX_BODY_BYTES.
 */
export function redactPaths(message: string): string {
  return (
    dropAtSuffix(message)
      .replace(
        /(["'])(?:[A-Za-z]:[\\/]|\\\\(?=\\*[^\s\\/'"]+[\\/])|\/(?=(?:(?!\1)[^/\r\n])*\/))(?:(?!\1|:\s)[^\r\n])*(?=\1|:\s)/g,
        "$1[path]",
      )
      // An apostrophe inside a '...'-quoted path ended the quote above early: a quote
      // followed by a letter is part of the path, which goes on to the next quote.
      .replace(/'\[path\]'(?=\w)(?:[^'\r\n]*'(?=\w))*[^'\r\n]*'/g, "'[path]'")
      .replace(
        /(?<![\w.])(?:[A-Za-z]:\\|\\\\[?.]\\[A-Za-z]:\\|\\\\(?:[?.]\\(?:UNC\\)?)?(?=[^\s\\/:'"]+\\))(?:[^:"<>|?*\r\n]*\\)?[^\s'":<>|?*]*/g,
        "[path]",
      )
      .replace(/(?<![\w.])(?:[A-Za-z]:\/|\/(?=[^\s/'"]+\/))[^\s'"]*/g, "[path]")
  );
}

// " at <absolute path>" and the rest of the line, on the last line only (as a $ without the
// m flag would). Only that line is scanned, and (?<!\s) tries each run of spaces once, so a
// long message cannot make this backtrack.
function dropAtSuffix(message: string): string {
  const start = message.lastIndexOf("\n") + 1;
  const last = message.slice(start);
  const kept = last.replace(/(?<!\s)\s+at\s+(?:[A-Za-z]:[\\/]|\\\\(?=\\*[^\s\\/'"]+[\\/])|\/)\S.*$/, "");
  return kept === last ? message : (message.slice(0, start) + kept).trimEnd();
}

function errorMessage(status: number, body: unknown, write: boolean, tokenSet: boolean): string {
  const tokenVar = write ? "VEXREACH_CONSOLE_OPERATOR_TOKEN" : "VEXREACH_API_TOKEN";
  if (status === 401) {
    return tokenSet
      ? `The backend rejected the ${tokenVar} configured on the console server.`
      : `The backend requires an API token: set ${tokenVar} on the console server.`;
  }
  if (status === 403) {
    return `The ${tokenVar} configured on the console server lacks the role this request needs.`;
  }
  if (body && typeof body === "object") {
    const b = body as { detail?: unknown; message?: unknown; error_code?: unknown };
    if (typeof b.detail === "string") return redactPaths(b.detail);
    if (Array.isArray(b.detail)) {
      // Each entry on its own, so one entry's path cannot run into the next.
      return b.detail
        .map((d) => redactPaths(d && typeof d === "object" && "msg" in d ? String(d.msg) : String(d)))
        .join("; ");
    }
    if (typeof b.message === "string") return redactPaths(b.message);
    if (typeof b.error_code === "string") return b.error_code;
  }
  return `HTTP ${status}`;
}

/** Reads the body, aborting as soon as it exceeds MAX_BODY_BYTES. Returns null if too large. */
async function readBounded(res: Response): Promise<string | null> {
  const declared = Number(res.headers.get("content-length") ?? "0");
  if (declared > MAX_BODY_BYTES) {
    await res.body?.cancel();
    return null;
  }
  if (!res.body) return "";
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_BODY_BYTES) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(bytes);
}

type Query = Record<string, string | number | undefined | null>;

async function call<T>(
  method: "GET" | "POST",
  path: string,
  opts: { query?: Query; body?: unknown; write?: boolean } = {},
): Promise<ApiResult<T>> {
  const base = backendBase();
  if (!base) {
    return {
      ok: false,
      reason: "not_configured",
      message: "VEXREACH_API_BASE_URL is not set (or is not an http/https URL).",
    };
  }

  const url = new URL(path.replace(/^\/+/, ""), base);
  for (const [key, value] of Object.entries(opts.query ?? {})) {
    if (value !== undefined && value !== null && value !== "") {
      url.searchParams.set(key, String(value));
    }
  }

  const headers: Record<string, string> = { Accept: "application/json" };
  const token = opts.write
    ? process.env.VEXREACH_CONSOLE_OPERATOR_TOKEN?.trim()
    : process.env.VEXREACH_API_TOKEN?.trim();
  if (token) headers.Authorization = `Bearer ${token}`;
  if (opts.body !== undefined) headers["Content-Type"] = "application/json";

  try {
    const res = await fetch(url, {
      method,
      headers,
      body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    const text = await readBounded(res);
    if (text === null) {
      return { ok: false, reason: "too_large", message: "Backend response exceeded the size limit." };
    }
    let parsed: unknown = null;
    try {
      parsed = text ? JSON.parse(text) : null;
    } catch {
      parsed = null;
    }
    if (!res.ok) {
      return {
        ok: false,
        reason: "http",
        status: res.status,
        message: errorMessage(res.status, parsed, Boolean(opts.write), Boolean(token)),
        body: parsed,
      };
    }
    return { ok: true, status: res.status, data: parsed as T };
  } catch {
    return {
      ok: false,
      reason: "unreachable",
      message: "The backend is unreachable or did not answer in time.",
    };
  }
}

export function apiGet<T>(path: string, query?: Query): Promise<ApiResult<T>> {
  return call<T>("GET", path, { query });
}

export function apiPostWrite<T>(path: string, body: unknown): Promise<ApiResult<T>> {
  return call<T>("POST", path, { body, write: true });
}

export function assessmentPath(id: string, suffix = ""): string {
  return `api/v1/assessments/${encodeURIComponent(id)}${suffix}`;
}

/** Liveness of this web server only; never contacts the backend. */
export const dynamic = "force-static";

export function GET() {
  return Response.json({ status: "ok", service: "vexreach-console" });
}

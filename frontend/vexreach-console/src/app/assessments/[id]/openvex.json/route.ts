/** Download the assessment's OpenVEX document as a file (fetched server-side). */
import { apiGet, assessmentPath, routeId } from "@/lib/backend";

export const dynamic = "force-dynamic";

export async function GET(_req: Request, ctx: { params: Promise<{ id: string }> }) {
  const { id: rawId } = await ctx.params;
  const id = routeId(rawId);
  if (!id) {
    return Response.json({ error_code: "INVALID_ID" }, { status: 400 });
  }
  const res = await apiGet<unknown>(assessmentPath(id, "/openvex"));
  if (!res.ok) {
    const status = res.reason === "http" && res.status ? res.status : 502;
    return Response.json({ error_code: res.reason.toUpperCase(), message: res.message }, { status });
  }
  return new Response(JSON.stringify(res.data, null, 2), {
    headers: {
      "content-type": "application/json",
      "content-disposition": `attachment; filename="${id.replace(/[^A-Za-z0-9._-]/g, "_")}.openvex.json"`,
      "cache-control": "no-store",
    },
  });
}

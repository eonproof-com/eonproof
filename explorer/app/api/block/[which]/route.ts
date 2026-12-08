import { passthrough } from "@/lib/passthrough";

/** One block with its transactions, by height or by hash. */
export async function GET(request: Request, { params }: { params: Promise<{ which: string }> }) {
  const which = (await params).which;
  if (!/^([0-9]{1,12}|[0-9a-f]{64})$/.test(which)) return new Response(JSON.stringify({ error: "a block is named by its height or its hash" }), { status: 404, headers: { "Content-Type": "application/json" } });
  return passthrough(request, `/api/block/${which}`);
}

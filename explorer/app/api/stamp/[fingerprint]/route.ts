import { passthrough } from "@/lib/passthrough";

/** The confirmed payments that stamp a document, by its SHA-256 fingerprint. */
export async function GET(request: Request, { params }: { params: Promise<{ fingerprint: string }> }) {
  const fingerprint = (await params).fingerprint;
  if (!/^[0-9a-f]{64}$/.test(fingerprint)) return new Response(JSON.stringify({ error: "a fingerprint is 64 hex digits, lower case" }), { status: 400, headers: { "Content-Type": "application/json" } });
  return passthrough(request, `/api/stamp/${fingerprint}`);
}

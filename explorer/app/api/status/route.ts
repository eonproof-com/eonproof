import { passthrough } from "@/lib/passthrough";

/** Where the chain is: height, tip, difficulty and the like. */
export async function GET(request: Request) {
  return passthrough(request, "/api/status");
}

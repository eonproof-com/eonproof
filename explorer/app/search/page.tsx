import type { Metadata } from "next";
import { redirect } from "next/navigation";
import { Notice } from "@/components/ui";
import { search } from "@/lib/api";

export const metadata: Metadata = { title: "Search" };

export default async function SearchPage({ searchParams }: PageProps<"/search">) {
  const params = await searchParams;
  const query = typeof params.q === "string" ? params.q : "";
  const hit = await search(query);
  // `hit.value` comes from the node, which only returns a height, a hash or an address.
  if (hit) redirect(`/${hit.type}/${encodeURIComponent(hit.value)}`);
  return (
    <Notice title="Nothing matches that search">
      <p>
        Search for a block height, a 64-character block hash or transaction id, an address starting with{" "}
        <span className="font-mono text-sm">ep</span>, or a registered name. A transaction appears here once a block has confirmed it.
      </p>
    </Notice>
  );
}

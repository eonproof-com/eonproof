import type { Metadata } from "next";
import { PageTitle } from "@/components/ui";
import { StampCheck } from "@/components/stamp-check";

export const metadata: Metadata = { title: "Check a document's timestamp" };

export default function StampPage() {
  return (
    <>
      <PageTitle kind="Timestamps">Check a document</PageTitle>
      <p className="mb-6 max-w-2xl text-slate">
        Anyone can put a document&apos;s fingerprint on the chain. From then on the chain shows that the document existed at that
        time, and which address said so. Choose a file to see whether it was stamped.
      </p>
      <StampCheck />
      <h2 className="mt-12 mb-3 font-display text-xl font-bold">Stamping a document</h2>
      <div className="max-w-2xl space-y-3 text-slate">
        <p>
          A stamp is an ordinary payment from your wallet to itself, with the fingerprint as its memo. It costs the network fee
          and nothing else. Choose your file above: if it is not stamped yet, the page gives you the memo to paste into your
          wallet. From the command line it is one step:
        </p>
        <pre className="selectable overflow-x-auto rounded-lg border border-line bg-card px-4 py-3 font-mono text-sm text-ink">eonproof stamp --wallet my-wallet.json --file contract.pdf</pre>
        <p>
          Only the fingerprint is published, never the document. Keep the file exactly as it was: one changed byte gives a
          different fingerprint, and the stamp no longer matches. The fingerprint is the file&apos;s SHA-256, which any computer can
          work out, so a stamp can be checked without this site.
        </p>
      </div>
    </>
  );
}

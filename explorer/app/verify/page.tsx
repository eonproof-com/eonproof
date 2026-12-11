import type { Metadata } from "next";
import { PageTitle } from "@/components/ui";
import { MessageCheck } from "@/components/message-check";

export const metadata: Metadata = { title: "Check a signed message" };

export default function VerifyPage() {
  return (
    <>
      <PageTitle kind="Signed messages">Check a signed message</PageTitle>
      <p className="mb-6 max-w-2xl text-slate">
        The holder of an address can sign a piece of text with its key, to show the address is theirs without sending anything.
        Paste a signed message here to see whether it holds up, which address it speaks for and the names that address holds.
      </p>
      <MessageCheck />
      <h2 className="mt-12 mb-3 font-display text-xl font-bold">Signing a message</h2>
      <div className="max-w-2xl space-y-3 text-slate">
        <p>
          In the wallet, open Settings and then Signed messages, write the text and copy the result. From the command line:
        </p>
        <pre className="selectable overflow-x-auto rounded-lg border border-line bg-card px-4 py-3 font-mono text-sm text-ink">eonproof sign-message --wallet my.json --message &quot;It is me&quot;</pre>
        <p>
          A signed message moves no coins and can never be turned into a payment. It shows who held the address when it was
          checked, not when it was signed: put a date in the text if that matters. It can be checked without this site, in any
          wallet or with <span className="font-mono text-sm text-ink">eonproof verify-message</span>.
        </p>
      </div>
    </>
  );
}

import { useState } from "react";
import type { Session } from "../api";
import { Card } from "../ui";
import { Messages } from "./Messages";
import { Names } from "./Names";
import { Stamp } from "./Stamp";

type Tool = "names" | "messages" | "stamp";

const TOOLS: { id: Tool; title: string; what: string }[] = [
  { id: "names", title: "Names", what: "Register a short name on the chain that leads to this address, so people can pay it instead." },
  { id: "messages", title: "Signed messages", what: "Show that this address is yours without sending anything, or check someone else's claim." },
  { id: "stamp", title: "Stamp a file", what: "Put a file's fingerprint on the chain, to show later that it existed by now and that this address said so." },
];

/** What an account can do besides paying and being paid. Each opens in place and leads back here. */
export function Tools({ session, onSent }: { session: Session; onSent: () => void }) {
  const [open, setOpen] = useState<Tool | null>(null);
  const back = () => setOpen(null);
  if (open === "names") return <Names me={session.address} onBack={back} />;
  if (open === "messages") return <Messages me={session.address} onBack={back} />;
  if (open === "stamp") return <Stamp me={session.address} onBack={back} onSent={onSent} />;
  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl font-bold">Tools</h1>
        <p className="mt-1 text-slate">What this account can do besides paying and being paid.</p>
      </div>
      <Card>
        <ul className="divide-y divide-line">
          {TOOLS.map((tool) => (
            <li key={tool.id}>
              <button type="button" onClick={() => setOpen(tool.id)} className="flex w-full items-center justify-between gap-6 px-6 py-4 text-left hover:bg-tint/50">
                <span>
                  <span className="block font-semibold">{tool.title}</span>
                  <span className="block text-sm text-slate">{tool.what}</span>
                </span>
                <span aria-hidden className="text-slate">
                  →
                </span>
              </button>
            </li>
          ))}
        </ul>
      </Card>
    </div>
  );
}

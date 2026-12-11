import { useRef, useState } from "react";
import { api, message as problemText, TICKER, type Quote, type Sent } from "../api";
import { Alert, Button, Card, CopyButton } from "../ui";

/** The smallest amount a payment can carry; a stamp pays it from this address to itself. */
const SMALLEST = "0.00000001";
/** A file is read whole to fingerprint it, so very large ones are left to the command line. */
const LARGEST = 1 << 30;

type Chosen = { name: string; fingerprint: string; quote: Quote };

/** Timestamping a file: its fingerprint goes on the chain in a payment this address signs. The file stays here. */
export function Stamp({ me, onBack, onSent }: { me: string; onBack: () => void; onSent: () => void }) {
  const input = useRef<HTMLInputElement>(null);
  const [reading, setReading] = useState<string | null>(null);
  const [chosen, setChosen] = useState<Chosen | null>(null);
  const [sent, setSent] = useState<Sent | null>(null);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);

  async function choose(file: File) {
    setProblem(null);
    setChosen(null);
    setSent(null);
    if (file.size > LARGEST) {
      setProblem("This file is larger than 1 GB. Stamp it from the command line instead: eonproof stamp --wallet FILE --file DOCUMENT");
      return;
    }
    setReading(file.name);
    try {
      const digest = await crypto.subtle.digest("SHA-256", await file.arrayBuffer());
      const fingerprint = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
      const quote = await api.quotePayment(me, SMALLEST, `stamp:${fingerprint}`);
      setChosen({ name: file.name, fingerprint, quote });
    } catch (e) {
      setProblem(e instanceof DOMException ? "This file could not be read." : problemText(e));
    } finally {
      setReading(null);
    }
  }

  async function stamp() {
    if (!chosen) return;
    setBusy(true);
    setProblem(null);
    try {
      const { quote } = chosen;
      setSent(await api.sendPayment(quote.to, quote.amount, quote.fee, quote.memo));
      onSent();
    } catch (e) {
      setProblem(problemText(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-8">
      <div>
        <Button variant="quiet" onClick={onBack}>
          Back to settings
        </Button>
        <h1 className="mt-4 font-display text-2xl font-bold">Stamp a file</h1>
        <p className="mt-1 text-slate">
          Put a file&apos;s fingerprint on the chain, signed by this address. From then on anyone holding the same file can see
          that it existed by that time and that this address said so. The file never leaves this computer.
        </p>
      </div>

      {sent && chosen ? (
        <section className="space-y-4">
          {sent.outcome === "sent" ? (
            <Alert tone="ok">
              The stamp for {chosen.name} is on its way. It counts from the block that takes it, usually within a few minutes.
            </Alert>
          ) : (
            <Alert tone="caution">{sent.message}</Alert>
          )}
          <Card className="space-y-4 p-6 text-sm">
            <div>
              <p className="text-slate">Fingerprint (SHA-256)</p>
              <p className="selectable font-mono text-xs break-all">{chosen.fingerprint}</p>
            </div>
            <div>
              <p className="text-slate">Transaction id</p>
              <p className="selectable font-mono text-xs break-all">{sent.id}</p>
            </div>
            <p className="text-slate">
              Keep the file exactly as it is. One changed byte gives a different fingerprint, and the stamp no longer matches.
              Anyone can check the file on the explorer&apos;s Timestamps page.
            </p>
            <div className="flex flex-wrap gap-3">
              <Button variant="quiet" onClick={() => api.openExplorer("tx", sent.id).catch(() => {})}>
                See it on the explorer
              </Button>
              <CopyButton text={sent.id} label="Copy id" />
              <Button
                variant="quiet"
                onClick={() => {
                  setChosen(null);
                  setSent(null);
                }}
              >
                Stamp another file
              </Button>
            </div>
          </Card>
        </section>
      ) : (
        <section className="space-y-4">
          <button
            type="button"
            onClick={() => input.current?.click()}
            className="w-full rounded-xl border border-dashed border-line px-6 py-10 text-center hover:border-verdigris"
          >
            <span className="block font-semibold">{chosen ? "Choose a different file" : "Choose a file"}</span>
            <span className="mt-1 block text-sm text-slate">Only its fingerprint is published, never the file.</span>
          </button>
          <input
            ref={input}
            type="file"
            className="hidden"
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) choose(file);
              e.target.value = "";
            }}
          />
          {reading && <p className="text-sm text-slate">Working out the fingerprint of {reading}…</p>}
          {problem && <Alert>{problem}</Alert>}
          {chosen && (
            <Card className="space-y-4 p-6 text-sm">
              <div>
                <p className="text-slate">File</p>
                <p className="selectable font-medium break-all">{chosen.name}</p>
              </div>
              <div>
                <p className="text-slate">Fingerprint (SHA-256)</p>
                <p className="selectable font-mono text-xs break-all">{chosen.fingerprint}</p>
              </div>
              <div>
                <p className="text-slate">Cost</p>
                <p>
                  <span className="font-medium">{chosen.quote.fee} {TICKER}</span>{" "}
                  <span className="text-slate">network fee. The stamp is a payment of {SMALLEST} from this address to itself, so nothing else is spent.</span>
                </p>
              </div>
              <p className="text-slate">
                A stamp is public and permanent: it shows this address and the fingerprint, and cannot be taken back.
              </p>
              <Button onClick={stamp} disabled={busy}>
                {busy ? "Stamping…" : "Stamp this file"}
              </Button>
            </Card>
          )}
        </section>
      )}
    </div>
  );
}

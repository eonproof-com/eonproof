import { useState, type FormEvent, type ReactNode } from "react";
import { api, message as problemText, type MessageCheck } from "../api";
import { AddressBlock, Alert, Button, Card, CopyButton, Field } from "../ui";

/** Signing a message to show this address is yours, and checking someone else's. */
export function Messages({ me, onBack }: { me: string; onBack: () => void }) {
  return (
    <div className="space-y-10">
      <div>
        <Button variant="quiet" onClick={onBack}>
          Back to settings
        </Button>
        <h1 className="mt-4 font-display text-2xl font-bold">Signed messages</h1>
        <p className="mt-1 text-slate">
          Show that an address is yours without sending anything, or check someone else&apos;s claim. A signed message moves no
          coins and can never be turned into a payment.
        </p>
      </div>
      <Sign me={me} />
      <Check />
    </div>
  );
}

function Sign({ me }: { me: string }) {
  const [text, setText] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const [signed, setSigned] = useState<string | null>(null);
  const bytes = new TextEncoder().encode(text).length;
  const tooLong = bytes > 2000;

  async function sign(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setProblem(null);
    try {
      setSigned(await api.signMessage(text, password));
      setPassword("");
    } catch (err) {
      setProblem(problemText(err));
    } finally {
      setBusy(false);
    }
  }

  if (signed) {
    return (
      <section className="space-y-4">
        <h2 className="font-display text-xl font-bold">Your signed message</h2>
        <Alert tone="ok">Signed. Give all of the text below to whoever asked; they can check it in their own wallet.</Alert>
        <Card className="p-6">
          <pre className="selectable max-h-64 overflow-auto font-mono text-xs break-all whitespace-pre-wrap">{signed}</pre>
        </Card>
        <div className="flex gap-3">
          <CopyButton text={signed} label="Copy signed message" />
          <Button
            variant="quiet"
            onClick={() => {
              setSigned(null);
              setText("");
            }}
          >
            Sign another
          </Button>
        </div>
      </section>
    );
  }

  return (
    <form onSubmit={sign} className="space-y-4">
      <h2 className="font-display text-xl font-bold">Sign a message</h2>
      <Card className="space-y-5 p-6">
        <div>
          <p className="mb-2 text-sm text-slate">Signing as</p>
          <AddressBlock address={me} />
        </div>
        <Area
          label="Message"
          value={text}
          onChange={setText}
          rows={4}
          hint="Say who it is for and the date, so it cannot be reused for something else. Anyone you give it to can read it."
          error={tooLong ? `A message holds at most 2,000 bytes; this is ${bytes.toLocaleString()}.` : null}
        />
        <Field label="This wallet's password, to sign" type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
      </Card>
      {problem && <Alert>{problem}</Alert>}
      <Button type="submit" disabled={busy || !text.trim() || !password || tooLong}>
        {busy ? "Signing…" : "Sign message"}
      </Button>
    </form>
  );
}

function Check() {
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const [found, setFound] = useState<MessageCheck | null>(null);

  async function check(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setProblem(null);
    setFound(null);
    try {
      setFound(await api.verifyMessage(text));
    } catch (err) {
      setProblem(problemText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={check} className="space-y-4">
      <h2 className="font-display text-xl font-bold">Check a signed message</h2>
      <Card className="p-6">
        <Area
          label="Signed message"
          value={text}
          onChange={(next) => {
            setText(next);
            setFound(null);
            setProblem(null);
          }}
          rows={6}
          hint="Paste all of it, from the first { to the last }."
        />
      </Card>
      {problem && <Alert>{problem}</Alert>}
      {found && (
        <>
          <Alert tone={found.good ? (found.checked_chain ? "ok" : "caution") : "danger"}>{found.verdict}</Alert>
          <Card className="space-y-4 p-6">
            <div>
              <p className="mb-2 text-sm text-slate">Address</p>
              <AddressBlock address={found.address} />
            </div>
            <div>
              <p className="mb-2 text-sm text-slate">Message</p>
              <p className="selectable break-words whitespace-pre-wrap">{found.message}</p>
            </div>
          </Card>
        </>
      )}
      <Button type="submit" disabled={busy || !text.trim()}>
        {busy ? "Checking…" : "Check message"}
      </Button>
    </form>
  );
}

function Area({ label, hint, value, onChange, rows, error }: { label: string; hint?: ReactNode; value: string; onChange: (text: string) => void; rows: number; error?: string | null }) {
  return (
    <label className="block">
      <span className="mb-1.5 block text-sm font-medium">{label}</span>
      <textarea
        value={value}
        onChange={(e) => onChange(e.target.value)}
        rows={rows}
        autoComplete="off"
        autoCorrect="off"
        autoCapitalize="off"
        spellCheck={false}
        className={`selectable w-full rounded-lg border bg-card px-3 py-2.5 text-sm ${error ? "border-danger" : "border-line"}`}
      />
      {error ? <span className="mt-1.5 block text-sm text-danger">{error}</span> : hint && <span className="mt-1.5 block text-sm text-slate">{hint}</span>}
    </label>
  );
}

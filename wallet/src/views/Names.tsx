import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, coins, message as problemText, TICKER, type NameView, type Names as NamesState, type Sent } from "../api";
import { AddressBlock, Alert, Button, Card, Field } from "../ui";

const NAME = /^(?!.*--)[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$/;

/** About how long is left, in words. */
function left(secs: number | null): string {
  if (secs === null) return "";
  if (secs >= 2 * 86_400) return `about ${Math.floor(secs / 86_400)} days`;
  if (secs >= 2 * 3_600) return `about ${Math.floor(secs / 3_600)} hours`;
  return `about ${Math.max(1, Math.floor(secs / 60))} minutes`;
}

/** The names this account holds on the chain, and registering a new one. */
export function Names({ me, onBack }: { me: string; onBack: () => void }) {
  const [state, setState] = useState<NamesState | null>(null);
  const [problem, setProblem] = useState<string | null>(null);

  const refresh = useCallback(() => api.names().then(setState, (e) => setProblem(problemText(e))), []);
  useEffect(() => {
    refresh();
  }, [refresh]);
  // Registrations under way move on each time the wallet looks.
  const registering = state?.registering ?? [];
  const underWay = registering.length > 0;
  useEffect(() => {
    if (!underWay) return;
    const timer = setInterval(refresh, 5000);
    return () => clearInterval(timer);
  }, [underWay, refresh]);

  return (
    <div className="space-y-10">
      <div>
        <Button variant="quiet" onClick={onBack}>
          Back to settings
        </Button>
        <h1 className="mt-4 font-display text-2xl font-bold">Names</h1>
        <p className="mt-1 text-slate">
          A name is a short word registered on the chain that leads to your address, so people can pay{" "}
          <span className="font-mono text-sm">yourname</span> instead of a long address. It is yours for a year at a time.
        </p>
      </div>
      {problem && <Alert>{problem}</Alert>}
      {state && !state.open && (
        <Alert tone="caution">
          This network does not register names yet
          {state.opens_at !== null ? `. It will from block ${state.opens_at.toLocaleString("en-US")}.` : "."}
        </Alert>
      )}
      {state?.note && <Alert tone="caution">{state.note}</Alert>}
      {underWay && (
        <Card className="space-y-3 p-6">
          <h2 className="font-display text-lg font-bold">Being registered</h2>
          <ul className="divide-y divide-line text-sm">
            {registering.map((one) => (
              <li key={one.name} className="flex flex-wrap items-baseline justify-between gap-3 py-2">
                <span className="font-mono font-semibold">{one.name}</span>
                <span className="text-slate">
                  {one.step === "reserved"
                    ? one.blocks_left > 0
                      ? `Reserved. Registered in about ${one.blocks_left} more block${one.blocks_left === 1 ? "" : "s"}.`
                      : "Reserved. Registering it now."
                    : "Registration sent, waiting for a block."}
                </span>
              </li>
            ))}
          </ul>
          <p className="text-sm text-slate">
            A name is first reserved without showing it to anyone, then registered a few blocks later, so that nobody can take
            it on seeing it. Keep the wallet open. If you close it, open it and come back here within a day to finish; otherwise
            only the small fee and the deposit for reserving are lost.
          </p>
        </Card>
      )}
      {state && state.names.length > 0 && (
        <section className="space-y-3">
          <h2 className="font-display text-lg font-bold">Your names</h2>
          {state.names.map((name) => (
            <Held key={name.name} name={name} me={me} onChanged={refresh} />
          ))}
        </section>
      )}
      {state?.open && <Register onStarted={setState} />}
    </div>
  );
}

function Register({ onStarted }: { onStarted: (state: NamesState) => void }) {
  const [text, setText] = useState("");
  const [found, setFound] = useState<NameView | null>(null);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const name = text.trim().toLowerCase();
  const wellFormed = NAME.test(name);

  async function check(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setProblem(null);
    try {
      setFound(await api.lookupName(name));
    } catch (e) {
      setProblem(problemText(e));
    } finally {
      setBusy(false);
    }
  }

  async function register() {
    if (!found) return;
    setBusy(true);
    setProblem(null);
    try {
      onStarted(await api.registerName(found.name, found.price));
      setText("");
      setFound(null);
    } catch (e) {
      setProblem(problemText(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="space-y-3">
      <h2 className="font-display text-lg font-bold">Register a name</h2>
      <Card className="space-y-4 p-6">
        <form onSubmit={check} className="space-y-4">
          <Field
            label="Name"
            mono
            value={text}
            onChange={(e) => {
              setText(e.target.value);
              setFound(null);
            }}
            maxLength={32}
            placeholder="yourname"
            error={name && !wellFormed ? "3 to 32 lowercase letters, digits and hyphens, with no hyphen first, last or doubled." : null}
            hint="Shorter names cost more. Five characters or more is the lowest price."
          />
          {!found && (
            <Button type="submit" variant="quiet" disabled={busy || !wellFormed}>
              {busy ? "Looking…" : "See if it is free"}
            </Button>
          )}
        </form>
        {found && found.state !== "free" && (
          <Alert tone="caution">
            {found.name} is taken{found.mine ? " by this account" : ""}.
            {found.state === "lapsed" && " It has run out, but its owner can still renew it for a while."}
          </Alert>
        )}
        {found && found.state === "free" && (
          <div className="space-y-3">
            <Alert tone="ok">
              {found.name} is free. A year of it costs {coins(found.price)} {TICKER}.
            </Alert>
            <p className="text-sm text-slate">
              The price is destroyed, not paid to anyone, and there are two small network fees. Registering takes a few
              blocks. After a year you renew it at the price of that day, or it becomes free for anyone.
            </p>
            <Button onClick={register} disabled={busy}>
              {busy ? "Reserving…" : `Register ${found.name} for ${coins(found.price)} ${TICKER}`}
            </Button>
          </div>
        )}
        {problem && <Alert>{problem}</Alert>}
      </Card>
    </section>
  );
}

function Held({ name, me, onChanged }: { name: NameView; me: string; onChanged: () => void }) {
  const [doing, setDoing] = useState<"renew" | "give" | null>(null);
  const [to, setTo] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const [sent, setSent] = useState<Sent | null>(null);

  async function run(action: () => Promise<Sent>) {
    setBusy(true);
    setProblem(null);
    try {
      setSent(await action());
      setDoing(null);
      setPassword("");
      setTimeout(onChanged, 4000);
    } catch (e) {
      setProblem(problemText(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card className="space-y-3 p-6 text-sm">
      <div className="flex flex-wrap items-baseline justify-between gap-3">
        <p className="selectable font-mono text-lg font-semibold">{name.name}</p>
        <p className={name.state === "lapsed" ? "text-amber" : "text-slate"}>
          {name.state === "lapsed" ? "Run out. Renew it to keep it." : `Yours for ${left(name.expires_in_secs)} more`}
        </p>
      </div>
      {sent && <Alert tone="ok">{sent.outcome === "sent" ? "Sent. It counts once a block takes it, usually within a few minutes." : sent.message}</Alert>}
      {doing === null && (
        <div className="flex gap-3">
          <Button variant="quiet" onClick={() => setDoing("renew")}>
            Add a year
          </Button>
          {name.state === "held" && (
            <Button variant="quiet" onClick={() => setDoing("give")}>
              Hand to another address
            </Button>
          )}
        </div>
      )}
      {doing === "renew" && (
        <div className="space-y-3 border-t border-line pt-3">
          <p className="text-slate">
            A year more costs {coins(name.price)} {TICKER}, which is destroyed, and a small network fee.
          </p>
          <div className="flex gap-3">
            <Button disabled={busy} onClick={() => run(() => api.renewName(name.name, name.price))}>
              {busy ? "Sending…" : `Pay ${coins(name.price)} ${TICKER}`}
            </Button>
            <Button variant="quiet" disabled={busy} onClick={() => setDoing(null)}>
              Cancel
            </Button>
          </div>
        </div>
      )}
      {doing === "give" && (
        <form
          className="space-y-3 border-t border-line pt-3"
          onSubmit={(e) => {
            e.preventDefault();
            run(() => api.giveName(name.name, to, password));
          }}
        >
          <p className="text-slate">The name will lead to the other address, and only its holder can hand it back.</p>
          <Field label="New holder's address" mono value={to} onChange={(e) => setTo(e.target.value)} placeholder="Paste the address" />
          <Field label="Wallet password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
          <div className="flex gap-3">
            <Button type="submit" disabled={busy || !to.trim() || !password || to.trim() === me}>
              {busy ? "Sending…" : `Hand over ${name.name}`}
            </Button>
            <Button variant="quiet" type="button" disabled={busy} onClick={() => setDoing(null)}>
              Cancel
            </Button>
          </div>
        </form>
      )}
      {problem && <Alert>{problem}</Alert>}
      {name.owner && doing === null && !sent && (
        <details className="text-slate">
          <summary className="cursor-pointer">The address it leads to</summary>
          <div className="mt-2">
            <AddressBlock address={name.owner} size="text-xs" />
          </div>
        </details>
      )}
    </Card>
  );
}

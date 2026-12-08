import { useCallback, useEffect, useState } from "react";
import { api, coins, message, shorten, TICKER, type AccountEntry, type Session } from "../api";
import { Alert, Button, Field } from "../ui";

type Doing = "list" | "add" | "find" | "rename" | "remove";

/**
 * The accounts of the open wallet's recovery phrase. They share the phrase
 * and the password, so with one open the others open at a click; a wallet
 * from another phrase has its own password and is opened from the lock screen.
 */
export function Accounts({
  session,
  balance,
  onSwitch,
  onRemoved,
  onClose,
}: {
  session: Session;
  /** The open account's balance, if a node has answered. */
  balance: string | null;
  onSwitch: (next: Session) => void;
  onRemoved: () => void;
  onClose: () => void;
}) {
  const [entries, setEntries] = useState<AccountEntry[] | null>(null);
  const [doing, setDoing] = useState<Doing>("list");
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  /** The account being removed. */
  const [target, setTarget] = useState<AccountEntry | null>(null);

  const load = useCallback(() => {
    api.accounts().then(setEntries, () => setEntries([]));
  }, []);
  useEffect(load, [load, session.name]);

  useEffect(() => {
    const key = (e: KeyboardEvent) => e.key === "Escape" && !busy && onClose();
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [busy, onClose]);

  const back = () => {
    // Nothing to go back from until the wallet has answered.
    if (busy) return;
    setDoing("list");
    setTarget(null);
    setName("");
    setPassword("");
    setProblem(null);
  };

  const run = async (work: () => Promise<void>) => {
    setBusy(true);
    setProblem(null);
    try {
      await work();
    } catch (e) {
      setProblem(message(e));
    } finally {
      setBusy(false);
    }
  };

  const mine = (entries ?? []).filter((e) => e.same_phrase).sort((a, b) => a.account - b.account);
  const others = (entries ?? []).filter((e) => !e.same_phrase);
  const suggestion = () => {
    const taken = new Set((entries ?? []).map((e) => e.name.toLowerCase()));
    for (let n = Math.max(2, (entries ?? []).length + 1); ; n++) if (!taken.has(`account ${n}`)) return `Account ${n}`;
  };

  return (
    <div className="fixed inset-0 z-20 flex items-start justify-center bg-ink/40 p-6 pt-20" onMouseDown={(e) => e.target === e.currentTarget && !busy && onClose()}>
      <div role="dialog" aria-modal="true" aria-label="Accounts" className="flex max-h-full w-full max-w-md flex-col rounded-xl border border-line bg-card p-6 shadow-xl">
        {doing === "list" && (
          <>
            <h2 className="font-display text-xl font-bold">Accounts</h2>
            <p className="mt-1 text-sm text-slate">
              {session.has_phrase
                ? "Accounts share this wallet's recovery phrase and password. Each has its own address."
                : "This wallet has no recovery phrase, so it holds one account."}
            </p>
            <ul className="mt-4 min-h-0 divide-y divide-line overflow-y-auto border-y border-line">
              {mine.map((entry) => (
                <li key={entry.name} className="group flex items-center gap-2">
                  <button
                    disabled={entry.current || busy}
                    onClick={() => run(async () => onSwitch(await api.switchAccount(entry.name)))}
                    className="flex min-w-0 flex-1 items-center gap-3 py-3 text-left enabled:hover:text-verdigris"
                  >
                    <span className="flex-1">
                      <span className="block font-semibold">{entry.name}</span>
                      <span className="block font-mono text-xs text-slate">{shorten(entry.address)}</span>
                    </span>
                    {entry.current && <span className="rounded-full bg-tint px-2.5 py-0.5 text-xs font-semibold text-verdigris">Open</span>}
                  </button>
                  <button
                    disabled={busy}
                    onClick={() => {
                      setNote(null);
                      setTarget(entry);
                      setDoing("remove");
                    }}
                    className="shrink-0 rounded-md px-2 py-1 text-xs font-semibold text-slate hover:text-danger disabled:opacity-50"
                    aria-label={`Remove ${entry.name} from this computer`}
                  >
                    Remove
                  </button>
                </li>
              ))}
            </ul>
            {note && (
              <div className="mt-4">
                <Alert tone="ok">{note}</Alert>
              </div>
            )}
            {problem && (
              <div className="mt-4">
                <Alert>{problem}</Alert>
              </div>
            )}
            <div className="mt-4 flex flex-wrap gap-2">
              {session.has_phrase && (
                <>
                  <Button
                    onClick={() => {
                      setName(suggestion());
                      setNote(null);
                      setDoing("add");
                    }}
                  >
                    Add an account
                  </Button>
                  <Button
                    variant="quiet"
                    onClick={() => {
                      setNote(null);
                      setDoing("find");
                    }}
                  >
                    Find accounts
                  </Button>
                </>
              )}
              <Button
                variant="quiet"
                onClick={() => {
                  setName(session.name);
                  setNote(null);
                  setDoing("rename");
                }}
              >
                Rename
              </Button>
              <Button variant="quiet" className="ml-auto" onClick={onClose}>
                Close
              </Button>
            </div>
            {others.length > 0 && (
              <p className="mt-4 text-sm text-slate">
                Also on this computer, from other recovery phrases: {others.map((e) => e.name).join(", ")}. Lock the wallet to open one with its own
                password.
              </p>
            )}
          </>
        )}

        {doing === "add" && (
          <form
            className="space-y-4"
            onSubmit={(e) => {
              e.preventDefault();
              run(async () => onSwitch(await api.addAccount(name.trim(), password)));
            }}
          >
            <h2 className="font-display text-xl font-bold">Add an account</h2>
            <p className="text-sm text-slate">
              A new address under the same recovery phrase. Nothing new needs writing down: the 24 words you have restore this account too.
            </p>
            <Field label="Name" value={name} onChange={(e) => setName(e.target.value)} maxLength={32} autoFocus />
            <Field label="This wallet's password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} error={problem} />
            <div className="flex gap-2">
              <Button type="submit" disabled={busy || !name.trim() || !password}>
                {busy ? "Adding…" : "Add account"}
              </Button>
              <Button type="button" variant="quiet" onClick={back}>
                Back
              </Button>
            </div>
          </form>
        )}

        {doing === "find" && (
          <form
            className="space-y-4"
            onSubmit={(e) => {
              e.preventDefault();
              run(async () => {
                const added = await api.findAccounts(password);
                setNote(added.length === 0 ? "No other used accounts were found for this recovery phrase." : `Added ${added.join(", ")}.`);
                load();
                back();
              });
            }}
          >
            <h2 className="font-display text-xl font-bold">Find accounts</h2>
            <p className="text-sm text-slate">
              If this recovery phrase was used for other accounts elsewhere, such as on a phone, they are found on the chain and added here. Accounts
              are tried in order; five unused in a row end the search.
            </p>
            <Field label="This wallet's password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} error={problem} autoFocus />
            <div className="flex gap-2">
              <Button type="submit" disabled={busy || !password}>
                {busy ? "Looking…" : "Look on the chain"}
              </Button>
              <Button type="button" variant="quiet" onClick={back}>
                Back
              </Button>
            </div>
          </form>
        )}

        {doing === "rename" && (
          <form
            className="space-y-4"
            onSubmit={(e) => {
              e.preventDefault();
              run(async () => {
                onSwitch(await api.renameWallet(name.trim()));
                back();
              });
            }}
          >
            <h2 className="font-display text-xl font-bold">Rename</h2>
            <p className="text-sm text-slate">Only the name on this computer changes. The address and recovery phrase stay the same.</p>
            <Field label="Name" value={name} onChange={(e) => setName(e.target.value)} maxLength={32} error={problem} autoFocus />
            <div className="flex gap-2">
              <Button type="submit" disabled={busy || !name.trim() || name.trim() === session.name}>
                Save name
              </Button>
              <Button type="button" variant="quiet" onClick={back}>
                Back
              </Button>
            </div>
          </form>
        )}

        {doing === "remove" && (
          <form
            className="space-y-4"
            onSubmit={(e) => {
              e.preventDefault();
              run(async () => {
                const gone = target ?? { name: session.name, current: true };
                await api.removeWallet(password, gone.current ? undefined : gone.name);
                if (gone.current) return onRemoved();
                setDoing("list");
                setTarget(null);
                setPassword("");
                setNote(`${gone.name} was removed from this computer.`);
                load();
              });
            }}
          >
            <h2 className="font-display text-xl font-bold">Remove {target?.name ?? session.name} from this computer</h2>
            <p className="text-sm text-slate">
              Its files are deleted from this computer. Nothing on the chain changes: the coins stay at the address{" "}
              <span className="font-mono text-xs">{shorten(target?.address ?? session.address)}</span>
              {(!target || target.current) && balance !== null && Number(balance) > 0 ? (
                <>
                  , which holds{" "}
                  <span className="font-semibold text-ink">
                    {coins(balance)} {TICKER}
                  </span>
                </>
              ) : null}
              .{target && !target.current ? " Open the account first if you want to see what it holds." : ""}
            </p>
            <Alert tone={session.has_phrase ? "caution" : "danger"}>
              {session.has_phrase
                ? "Afterwards only the 24-word recovery phrase brings this account back. Make sure you have it written down."
                : "This wallet has no recovery phrase. Unless you have a copy of its files, removing it loses its coins for good."}
            </Alert>
            <Field label="This wallet's password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} error={problem} autoFocus />
            <div className="flex gap-2">
              <Button type="submit" variant="danger" disabled={busy || !password}>
                {busy ? "Removing…" : "Remove from this computer"}
              </Button>
              <Button type="button" variant="quiet" onClick={back}>
                Back
              </Button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
}

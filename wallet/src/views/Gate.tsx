import { useEffect, useState, type FormEvent } from "react";
import { api, coins, message, shorten, TICKER, VERSION, type Candidate, type SchemeInfo, type Session, type WalletEntry } from "../api";
import { Alert, Button, Card, Field, SchemeBadge, Wordmark } from "../ui";
import { PhraseBackup } from "./Phrase";

/** What the user sees with no wallet open: choose one and unlock it, or make one. */
export function Gate({
  notice,
  hold,
  onOpen,
}: {
  notice: string | null;
  /** Keeps the window here while a new wallet's phrase is being written down. */
  hold: (on: boolean) => void;
  onOpen: (session: Session) => void;
}) {
  const [wallets, setWallets] = useState<WalletEntry[] | null>(null);
  const [mode, setMode] = useState<"unlock" | "create" | "recover">("unlock");

  useEffect(() => {
    api.listWallets().then(setWallets, () => setWallets([]));
  }, [mode]);

  if (wallets === null) return null;

  return (
    <div className="flex min-h-full items-center justify-center px-6 py-10">
      <div className="w-full max-w-xl">
        <div className="mb-8 text-center">
          <div className="flex justify-center">
            <Wordmark />
          </div>
          <p className="mt-2 text-sm text-slate">Your keys stay on this computer, encrypted with your password.</p>
          <p className="mt-1 font-mono text-xs text-slate">Version {VERSION}</p>
        </div>
        <div className="mb-4">
          <Alert tone="caution">
            Experimental software. Eonproof has not been independently audited. Use it at your own risk, and do not
            keep more in it than you can afford to lose.
          </Alert>
        </div>
        {notice && (
          <div className="mb-4">
            <Alert tone="caution">{notice}</Alert>
          </div>
        )}
        {mode === "recover" ? (
          <Recover onCancel={() => setMode("unlock")} onOpen={onOpen} />
        ) : mode === "create" || wallets.length === 0 ? (
          <Create
            first={wallets.length === 0}
            hold={hold}
            onCancel={() => setMode("unlock")}
            onRecover={() => setMode("recover")}
            onOpen={onOpen}
          />
        ) : (
          <Unlock wallets={wallets} onCreate={() => setMode("create")} onRecover={() => setMode("recover")} onOpen={onOpen} />
        )}
      </div>
    </div>
  );
}

function Unlock({
  wallets,
  onCreate,
  onRecover,
  onOpen,
}: {
  wallets: WalletEntry[];
  onCreate: () => void;
  onRecover: () => void;
  onOpen: (session: Session) => void;
}) {
  const [name, setName] = useState(wallets[0].name);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const chosen = wallets.find((w) => w.name === name) ?? wallets[0];

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      onOpen(await api.unlock(chosen.name, password));
    } catch (e) {
      setError(message(e));
      setBusy(false);
    } finally {
      setPassword("");
    }
  };

  return (
    <Card className="p-6">
      <form onSubmit={submit} className="space-y-4">
        <h1 className="font-display text-xl font-bold">Unlock a wallet</h1>
        {wallets.length > 1 && (
          <label className="block">
            <span className="mb-1.5 block text-sm font-medium">Wallet</span>
            <select
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="w-full rounded-lg border border-line bg-card px-3 py-2.5"
            >
              {wallets.map((w) => (
                <option key={w.name} value={w.name}>
                  {w.name}
                </option>
              ))}
            </select>
          </label>
        )}
        <div className="rounded-lg bg-fog px-3 py-2.5 text-sm">
          <div className="font-semibold">{chosen.name}</div>
          <div className="font-mono text-xs text-slate">{shorten(chosen.address, 14, 10)}</div>
        </div>
        <Field
          label="Password"
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          autoFocus
          error={error}
        />
        <Button type="submit" disabled={busy || password.length === 0} className="w-full">
          {busy ? "Unlocking…" : "Unlock"}
        </Button>
        <button type="button" onClick={onCreate} className="w-full text-sm font-semibold text-verdigris hover:underline">
          Create another wallet
        </button>
        <button type="button" onClick={onRecover} className="w-full text-sm font-semibold text-verdigris hover:underline">
          Restore a wallet from its recovery phrase
        </button>
      </form>
    </Card>
  );
}

function Create({
  first,
  hold,
  onCancel,
  onRecover,
  onOpen,
}: {
  first: boolean;
  hold: (on: boolean) => void;
  onCancel: () => void;
  onRecover: () => void;
  onOpen: (session: Session) => void;
}) {
  const [made, setMade] = useState<{ session: Session; phrase: string } | null>(null);
  const [schemes, setSchemes] = useState<SchemeInfo[]>([]);
  const [scheme, setScheme] = useState("");
  const [name, setName] = useState(first ? "Main" : "");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [understood, setUnderstood] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.schemes().then((list) => {
      setSchemes(list);
      setScheme(list.find((s) => s.recommended)?.name ?? list[0]?.name ?? "");
    });
  }, []);

  const mismatch = confirm.length > 0 && password !== confirm;
  const tooShort = password.length > 0 && password.length < 10;
  const ready = name.trim() && password.length >= 10 && password === confirm && understood && scheme && !busy;
  const chosen = schemes.find((s) => s.name === scheme);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    hold(true);
    try {
      const session = await api.createWallet(name.trim(), password, scheme);
      const phrase = await api.revealPhrase(password);
      setPassword("");
      setConfirm("");
      setMade({ session, phrase });
    } catch (e) {
      hold(false);
      setError(message(e));
      setBusy(false);
    }
  };

  if (made) {
    return <PhraseBackup phrase={made.phrase} onDone={() => onOpen(made.session)} />;
  }

  return (
    <Card className="p-6">
      <form onSubmit={submit} className="space-y-4">
        <h1 className="font-display text-xl font-bold">{first ? "Create your first wallet" : "Create a wallet"}</h1>
        <Field label="Name" value={name} onChange={(e) => setName(e.target.value)} maxLength={32} hint="Only to tell your wallets apart." />
        <label className="block">
          <span className="mb-1.5 block text-sm font-medium">Signature scheme</span>
          <select
            value={scheme}
            onChange={(e) => setScheme(e.target.value)}
            className="w-full rounded-lg border border-line bg-card px-3 py-2.5"
          >
            {schemes.map((s) => (
              <option key={s.name} value={s.name}>
                {s.name}
                {s.recommended ? " (recommended)" : ""}
              </option>
            ))}
          </select>
          {chosen && (
            <span className="mt-2 block text-sm text-slate">
              <SchemeBadge name={chosen.name} />
              <span className="mt-1 block">{chosen.note} You can change it later without changing your address.</span>
            </span>
          )}
        </label>
        <Field
          label="Password"
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          error={tooShort ? "Use at least 10 characters." : null}
          hint="At least 10 characters. A few unrelated words work well."
        />
        <Field
          label="Password again"
          type="password"
          value={confirm}
          onChange={(e) => setConfirm(e.target.value)}
          error={mismatch ? "The two passwords are different." : null}
        />
        <label className="flex items-start gap-3 rounded-lg border border-amber px-3 py-3 text-sm">
          <input type="checkbox" checked={understood} onChange={(e) => setUnderstood(e.target.checked)} className="mt-1" />
          <span>
            I understand that nobody can reset anything for me. On the next screen I get a recovery phrase; if I lose
            both it and this computer, the coins are gone for good.
          </span>
        </label>
        {error && <Alert>{error}</Alert>}
        <Button type="submit" disabled={!ready} className="w-full">
          {busy ? "Creating…" : "Create wallet"}
        </Button>
        {first ? (
          <button type="button" onClick={onRecover} className="w-full text-sm font-semibold text-verdigris hover:underline">
            I already have a recovery phrase
          </button>
        ) : (
          <button type="button" onClick={onCancel} className="w-full text-sm font-semibold text-verdigris hover:underline">
            Back to unlock
          </button>
        )}
      </form>
    </Card>
  );
}

/** Restoring from a phrase: enter it, pick which account it opens, choose a name and password. */
function Recover({ onCancel, onOpen }: { onCancel: () => void; onOpen: (session: Session) => void }) {
  const [phrase, setPhrase] = useState("");
  const [candidates, setCandidates] = useState<Candidate[] | null>(null);
  const [scheme, setScheme] = useState("");
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const count = phrase.trim() ? phrase.trim().split(/\s+/).length : 0;

  const find = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const found = await api.recoveryCandidates(phrase);
      setCandidates(found);
      setScheme((found.find((c) => c.used) ?? found.find((c) => c.recommended) ?? found[0]).scheme);
    } catch (e) {
      setError(message(e));
    } finally {
      setBusy(false);
    }
  };

  const restore = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      onOpen(await api.recoverWallet(name.trim(), phrase, password, scheme));
    } catch (e) {
      setError(message(e));
      setBusy(false);
    }
  };

  if (candidates === null) {
    return (
      <Card className="p-6">
        <form onSubmit={find} className="space-y-4">
          <h1 className="font-display text-xl font-bold">Restore from a recovery phrase</h1>
          <label className="block">
            <span className="mb-1.5 block text-sm font-medium">Your 24 words, in order</span>
            <textarea
              value={phrase}
              onChange={(e) => setPhrase(e.target.value)}
              rows={4}
              autoFocus
              autoComplete="off"
              autoCorrect="off"
              autoCapitalize="off"
              spellCheck={false}
              className="selectable w-full rounded-lg border border-line bg-card px-3 py-2.5 font-mono text-sm"
            />
            <span className="mt-1.5 block text-sm text-slate">
              {count} of 24 words. Separate them with spaces; capital letters do not matter.
            </span>
          </label>
          {error && <Alert>{error}</Alert>}
          <Button type="submit" disabled={busy || count !== 24} className="w-full">
            {busy ? "Looking for your wallet…" : "Continue"}
          </Button>
          <button type="button" onClick={onCancel} className="w-full text-sm font-semibold text-verdigris hover:underline">
            Back
          </button>
        </form>
      </Card>
    );
  }

  const anyUsed = candidates.some((c) => c.used);
  const online = candidates.some((c) => c.balance !== null);
  const mismatch = confirm.length > 0 && password !== confirm;
  const tooShort = password.length > 0 && password.length < 10;
  const ready = name.trim() && password.length >= 10 && password === confirm && scheme && !busy;

  return (
    <Card className="p-6">
      <form onSubmit={restore} className="space-y-4">
        <h1 className="font-display text-xl font-bold">Choose the account to restore</h1>
        <p className="text-sm text-slate">
          A phrase opens one account per signature scheme.{" "}
          {anyUsed
            ? "The one that has been used is selected."
            : online
              ? "None of them has been used on this network yet; pick the scheme the wallet was created with."
              : "No node could be asked, so balances are unknown; pick the scheme the wallet was created with."}
        </p>
        <div className="space-y-2">
          {candidates.map((c) => (
            <label
              key={c.scheme}
              className={`flex cursor-pointer items-start gap-3 rounded-lg border px-3 py-2.5 text-sm ${
                scheme === c.scheme ? "border-verdigris bg-tint" : "border-line"
              }`}
            >
              <input type="radio" name="scheme" checked={scheme === c.scheme} onChange={() => setScheme(c.scheme)} className="mt-1" />
              <span className="min-w-0 flex-1">
                <SchemeBadge name={c.scheme} />
                <span className="block font-mono text-xs text-slate">{shorten(c.address, 14, 10)}</span>
              </span>
              <span className="shrink-0 text-right">
                {c.balance === null ? (
                  <span className="text-slate">unknown</span>
                ) : c.used ? (
                  <span className="font-mono font-semibold tabular-nums">
                    {coins(c.balance)} {TICKER}
                  </span>
                ) : (
                  <span className="text-slate">not used</span>
                )}
              </span>
            </label>
          ))}
        </div>
        <Field label="Name for this wallet" value={name} onChange={(e) => setName(e.target.value)} maxLength={32} />
        <Field
          label="New password"
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          error={tooShort ? "Use at least 10 characters." : null}
          hint="Protects the wallet on this computer. It does not need to be the old one."
        />
        <Field
          label="Password again"
          type="password"
          value={confirm}
          onChange={(e) => setConfirm(e.target.value)}
          error={mismatch ? "The two passwords are different." : null}
        />
        {error && <Alert>{error}</Alert>}
        <Button type="submit" disabled={!ready} className="w-full">
          {busy ? "Restoring…" : "Restore wallet"}
        </Button>
        <button type="button" onClick={onCancel} className="w-full text-sm font-semibold text-verdigris hover:underline">
          Cancel
        </button>
      </form>
    </Card>
  );
}

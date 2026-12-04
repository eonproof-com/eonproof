import { useEffect, useState, type FormEvent } from "react";
import { api, message, shorten, type SchemeInfo, type Session, type WalletEntry } from "../api";
import { Alert, Button, Card, Field, SchemeBadge, Wordmark } from "../ui";

/** What the user sees with no wallet open: choose one and unlock it, or make one. */
export function Gate({ notice, onOpen }: { notice: string | null; onOpen: (session: Session) => void }) {
  const [wallets, setWallets] = useState<WalletEntry[] | null>(null);
  const [creating, setCreating] = useState(false);

  useEffect(() => {
    api.listWallets().then(setWallets, () => setWallets([]));
  }, [creating]);

  if (wallets === null) return null;

  return (
    <div className="flex min-h-full items-center justify-center px-6 py-10">
      <div className="w-full max-w-md">
        <div className="mb-8 text-center">
          <div className="flex justify-center">
            <Wordmark />
          </div>
          <p className="mt-2 text-sm text-slate">Your keys stay on this computer, encrypted with your password.</p>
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
        {creating || wallets.length === 0 ? (
          <Create first={wallets.length === 0} onCancel={() => setCreating(false)} onOpen={onOpen} />
        ) : (
          <Unlock wallets={wallets} onCreate={() => setCreating(true)} onOpen={onOpen} />
        )}
      </div>
    </div>
  );
}

function Unlock({
  wallets,
  onCreate,
  onOpen,
}: {
  wallets: WalletEntry[];
  onCreate: () => void;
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
      </form>
    </Card>
  );
}

function Create({ first, onCancel, onOpen }: { first: boolean; onCancel: () => void; onOpen: (session: Session) => void }) {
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
    try {
      onOpen(await api.createWallet(name.trim(), password, scheme));
    } catch (e) {
      setError(message(e));
      setBusy(false);
    }
  };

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
            I understand that nobody can reset this password. If I forget it, or lose the wallet file, the coins are
            gone for good.
          </span>
        </label>
        {error && <Alert>{error}</Alert>}
        <Button type="submit" disabled={!ready} className="w-full">
          {busy ? "Creating…" : "Create wallet"}
        </Button>
        {!first && (
          <button type="button" onClick={onCancel} className="w-full text-sm font-semibold text-verdigris hover:underline">
            Back to unlock
          </button>
        )}
      </form>
    </Card>
  );
}

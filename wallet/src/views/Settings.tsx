import { useEffect, useState, type FormEvent } from "react";
import { api, message, shorten, type Overview, type Session, type Settings } from "../api";
import { Alert, Button, Card, CopyButton, Field, SchemeBadge } from "../ui";

export function SettingsView({ session, overview, onChanged }: { session: Session; overview: Overview | null; onChanged: () => void }) {
  const [settings, setSettings] = useState<Settings | null>(null);
  const [node, setNode] = useState("");
  const [explorer, setExplorer] = useState("");
  const [folder, setFolder] = useState("");
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [confirmReset, setConfirmReset] = useState(false);

  const load = (s: Settings) => {
    setSettings(s);
    setNode(s.node);
    setExplorer(s.explorer);
  };

  useEffect(() => {
    api.getSettings().then(load);
    api.walletFolder().then(setFolder);
  }, []);

  const save = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    setSaved(false);
    try {
      load(await api.setSettings(node, explorer));
      setSaved(true);
      onChanged();
    } catch (e) {
      setError(message(e));
    }
  };

  const reset = async () => {
    load(await api.forgetNetwork());
    setConfirmReset(false);
    onChanged();
  };

  if (!settings) return null;

  return (
    <div className="space-y-8">
      <h1 className="font-display text-2xl font-bold">Settings</h1>

      <section className="space-y-3">
        <h2 className="font-display text-lg font-bold">This wallet</h2>
        <Card className="space-y-4 p-6 text-sm">
          <div>
            <p className="text-slate">Signs with</p>
            <SchemeBadge name={session.scheme} />
          </div>
          <div>
            <p className="text-slate">Wallet files are kept in</p>
            <p className="selectable font-mono text-xs break-all">{folder}</p>
            <p className="mt-2 text-slate">
              Back this folder up somewhere safe. Each file is encrypted with its password, and without both the file
              and the password the coins cannot be recovered.
            </p>
            <div className="mt-3">
              <CopyButton text={folder} label="Copy folder path" />
            </div>
          </div>
        </Card>
      </section>

      <section className="space-y-3">
        <h2 className="font-display text-lg font-bold">Connection</h2>
        <Card className="p-6">
          <form onSubmit={save} className="space-y-5">
            <Field
              label="Node address"
              mono
              value={node}
              onChange={(e) => setNode(e.target.value)}
              hint="The wallet interface of a node you run or trust, as IP:port. It shows your balance and relays your payments; it never sees your key."
            />
            <Field
              label="Explorer address (optional)"
              mono
              value={explorer}
              onChange={(e) => setExplorer(e.target.value)}
              hint="A node's explorer interface, as IP:port. Only used to list past payments."
            />
            {error && <Alert>{error}</Alert>}
            {saved && <Alert tone="ok">Saved.</Alert>}
            <Button type="submit">Save connection</Button>
          </form>
        </Card>
      </section>

      <section className="space-y-3">
        <h2 className="font-display text-lg font-bold">Network</h2>
        <Card className="space-y-4 p-6 text-sm">
          {settings.network ? (
            <>
              <p>
                This wallet signs only for chain id <strong>{settings.network.chain_id}</strong>, genesis{" "}
                <span className="font-mono text-xs">{shorten(settings.network.genesis, 12, 8)}</span>. A node on any
                other network is refused, so it cannot trick the wallet into signing for the wrong chain.
              </p>
              {overview && !overview.connected && overview.problem?.includes("different network") && (
                <Alert tone="caution">The node you are connected to is on a different network.</Alert>
              )}
              {confirmReset ? (
                <div className="space-y-3">
                  <Alert tone="caution">
                    After a reset, the next node this wallet contacts decides which network it signs for. Only do this
                    if you are moving to a different network on purpose.
                  </Alert>
                  <div className="flex gap-3">
                    <Button variant="danger" onClick={reset}>
                      Reset network
                    </Button>
                    <Button variant="quiet" onClick={() => setConfirmReset(false)}>
                      Keep it
                    </Button>
                  </div>
                </div>
              ) : (
                <Button variant="quiet" onClick={() => setConfirmReset(true)}>
                  Reset network…
                </Button>
              )}
            </>
          ) : (
            <p className="text-slate">
              Not chosen yet. The wallet remembers the network of the first node it reaches and refuses any other
              afterwards.
            </p>
          )}
        </Card>
      </section>

      <p className="text-sm text-slate">The wallet locks itself after 10 minutes without activity.</p>
    </div>
  );
}

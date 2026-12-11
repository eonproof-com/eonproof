import { useEffect, useState, type FormEvent } from "react";
import { Messages } from "./Messages";
import { Names } from "./Names";
import { Stamp } from "./Stamp";
import {
  api,
  message,
  shorten,
  TICKER,
  type KeyChangeQuote,
  type NetworkChoice,
  type Overview,
  type SchemeInfo,
  type Sent,
  type Session,
  type Settings,
} from "../api";
import { Alert, Button, Card, CopyButton, Field, SchemeBadge, Switch } from "../ui";
import { PhraseGrid } from "./Phrase";

export function SettingsView({ session, overview, onChanged }: { session: Session; overview: Overview | null; onChanged: () => void }) {
  const [settings, setSettings] = useState<Settings | null>(null);
  const [node, setNode] = useState("");
  const [explorer, setExplorer] = useState("");
  const [builtin, setBuiltin] = useState(true);
  const [light, setLight] = useState(false);
  const [servers, setServers] = useState("");
  const [folder, setFolder] = useState("");
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [confirmReset, setConfirmReset] = useState(false);
  const [networks, setNetworks] = useState<NetworkChoice[]>([]);
  const [moveTo, setMoveTo] = useState<NetworkChoice | null>(null);
  const [moving, setMoving] = useState(false);
  const [networkError, setNetworkError] = useState<string | null>(null);
  const [messages, setMessages] = useState(false);
  const [namesOpen, setNamesOpen] = useState(false);
  const [stampOpen, setStampOpen] = useState(false);

  const load = (s: Settings) => {
    setSettings(s);
    setNode(s.node);
    setExplorer(s.explorer);
    setBuiltin(s.builtin_node);
    setLight(s.light);
    setServers(s.light_servers.join(" "));
  };

  useEffect(() => {
    api.getSettings().then(load);
    api.walletFolder().then(setFolder);
    api.listNetworks().then(setNetworks);
  }, []);

  const switchNetwork = async () => {
    if (!moveTo) return;
    setMoving(true);
    setNetworkError(null);
    try {
      load(await api.switchNetwork(moveTo.name));
      setNetworks(await api.listNetworks());
      setMoveTo(null);
      onChanged();
    } catch (e) {
      setNetworkError(message(e));
    } finally {
      setMoving(false);
    }
  };

  const save = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    setSaved(false);
    try {
      await api.setSettings(node, explorer, builtin, light);
      load(await api.setLightServers(servers.split(/[\s,]+/).filter(Boolean)));
      setSaved(true);
      onChanged();
    } catch (e) {
      setError(message(e));
    }
  };

  const reset = async () => {
    load(await api.forgetNetwork());
    setNetworks(await api.listNetworks());
    setConfirmReset(false);
    onChanged();
  };

  if (!settings) return null;
  if (messages) return <Messages me={session.address} onBack={() => setMessages(false)} />;
  if (namesOpen) return <Names me={session.address} onBack={() => setNamesOpen(false)} />;
  if (stampOpen) return <Stamp me={session.address} onBack={() => setStampOpen(false)} onSent={onChanged} />;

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
          <KeyChange session={session} overview={overview} onChanged={onChanged} />
          <RecoveryPhrase session={session} />
          <div className="flex items-center justify-between gap-4 border-t border-line pt-4">
            <div>
              <p className="font-medium">Names</p>
              <p className="text-slate">Register a short name on the chain that leads to this address, so people can pay it instead.</p>
            </div>
            <Button variant="quiet" onClick={() => setNamesOpen(true)}>
              Open
            </Button>
          </div>
          <div className="flex items-center justify-between gap-4 border-t border-line pt-4">
            <div>
              <p className="font-medium">Signed messages</p>
              <p className="text-slate">Show that this address is yours without sending anything, or check someone else&apos;s claim.</p>
            </div>
            <Button variant="quiet" onClick={() => setMessages(true)}>
              Open
            </Button>
          </div>
          <div className="flex items-center justify-between gap-4 border-t border-line pt-4">
            <div>
              <p className="font-medium">Stamp a file</p>
              <p className="text-slate">Put a file&apos;s fingerprint on the chain, to show later that it existed by now and that this address said so.</p>
            </div>
            <Button variant="quiet" onClick={() => setStampOpen(true)}>
              Open
            </Button>
          </div>
          <div className="border-t border-line pt-4">
            <p className="text-slate">Wallet files are kept in</p>
            <p className="selectable font-mono text-xs break-all">{folder}</p>
            <p className="mt-2 text-slate">
              {session.has_phrase
                ? "These files are the wallet on this computer, encrypted with your password. Your recovery phrase restores the wallet without them."
                : "This wallet has no recovery phrase, so these files are the only copy. Back this folder up somewhere safe; each file is encrypted with its password, and without both the coins cannot be recovered."}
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
            <div className="space-y-2">
              <Switch label="Built-in node" on={builtin} onChange={setBuiltin} />
              <p className="text-sm text-slate">
                The wallet connects to the network itself, keeps its own copy of the chain and checks every block.
                Nothing else to install, and mining works from the Mine screen. Turn it off to use a node you run
                separately.
              </p>
            </div>
            {builtin && (
              <div className="space-y-2">
                <Switch label="Light mode" on={light} onChange={setLight} />
                <p className="text-sm text-slate">
                  The wallet keeps only the small header of each block, about 44 MB a year, and is ready in moments.
                  It checks the proof of work itself and asks this network's public server for proof of your balance
                  and payments, so the server cannot show you coins that are not there. It does not check other
                  people's payments as a full node does, it cannot mine, and mining rewards still maturing are not
                  shown. The server sees which addresses you ask about, which the built-in node tells nobody.
                </p>
                {light && (
                  <Field
                    label="Servers of your choice (optional)"
                    mono
                    value={servers}
                    onChange={(e) => setServers(e.target.value)}
                    placeholder="https://…"
                    hint="Leave empty to ask this network's public server. To ask others instead, such as a node you run, give their web addresses separated by spaces. Each is the explorer interface of a full node, reached over HTTPS. With several, the wallet keeps working while any one of them answers."
                  />
                )}
              </div>
            )}
            {!builtin && (
              <>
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
              </>
            )}
            {error && <Alert>{error}</Alert>}
            {saved && <Alert tone="ok">Saved.</Alert>}
            <Button type="submit">Save connection</Button>
          </form>
        </Card>
      </section>

      <section className="space-y-3">
        <h2 className="font-display text-lg font-bold">Network</h2>
        <Card className="space-y-4 p-6 text-sm">
          <div className="space-y-2">
            {networks.map((n) => (
              <div key={n.name} className="flex items-center justify-between gap-4 rounded-lg border border-ink/10 px-4 py-3">
                <div>
                  <p className="font-semibold">{n.title}</p>
                  <p className="text-slate">{n.test ? "For trying things out. Its coins have no value." : "The real network."}</p>
                </div>
                {n.current ? (
                  <span className="text-slate">In use</span>
                ) : (
                  <Button variant="quiet" onClick={() => setMoveTo(n)}>
                    Switch to {n.title}
                  </Button>
                )}
              </div>
            ))}
          </div>
          {networks.length === 1 && (
            <p className="text-slate">Other official networks appear here when a version of the wallet that knows them is installed.</p>
          )}
          {moveTo && (
            <div className="space-y-3">
              <Alert tone="caution">
                Your addresses and keys stay the same. Balances and history are separate on each network, and mining stops.
                {settings.builtin_node
                  ? settings.light
                    ? ` The wallet will fetch ${moveTo.title}'s block headers before balances show.`
                    : ` The built-in node will download ${moveTo.title} before balances show.`
                  : ` The node you connect to must be on ${moveTo.title}.`}
              </Alert>
              <div className="flex gap-3">
                <Button onClick={switchNetwork} disabled={moving}>
                  {moving ? "Switching…" : `Switch to ${moveTo.title}`}
                </Button>
                <Button variant="quiet" onClick={() => setMoveTo(null)} disabled={moving}>
                  Stay
                </Button>
              </div>
            </div>
          )}
          {networkError && <Alert tone="danger">{networkError}</Alert>}
          {settings.builtin_node ? (
            <>
              <p className="text-base font-semibold">
                {overview?.connected ? `${overview.network}${overview.chain_tag ? ` · ${overview.chain_tag}` : ""}` : "Connecting…"}
              </p>
              <p className="text-slate">
                The built-in node joins this network and the wallet signs for no other.
                {overview?.connected && overview.network_test && " Its coins have no value."}
              </p>
            </>
          ) : settings.network ? (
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

/** Moving the account to a new signing key: choose, review, confirm with the password. */
function KeyChange({ session, overview, onChanged }: { session: Session; overview: Overview | null; onChanged: () => void }) {
  const [open, setOpen] = useState(false);
  const [schemes, setSchemes] = useState<SchemeInfo[]>([]);
  const [scheme, setScheme] = useState("");
  const [quote, setQuote] = useState<KeyChangeQuote | null>(null);
  const [password, setPassword] = useState("");
  const [sent, setSent] = useState<Sent | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const unfinished = overview?.key_change === "unfinished" ? overview.new_scheme : null;

  useEffect(() => {
    api.schemes().then(setSchemes);
  }, []);

  const start = () => {
    setScheme(unfinished ?? schemes.find((s) => s.recommended)?.name ?? schemes[0]?.name ?? "");
    setQuote(null);
    setSent(null);
    setError(null);
    setPassword("");
    setOpen(true);
  };

  const close = () => {
    setOpen(false);
    setPassword("");
  };

  const review = async () => {
    setBusy(true);
    setError(null);
    try {
      setQuote(await api.quoteKeyChange(scheme));
    } catch (e) {
      setError(message(e));
    } finally {
      setBusy(false);
    }
  };

  const confirm = async (event: FormEvent) => {
    event.preventDefault();
    if (!quote) return;
    setBusy(true);
    setError(null);
    try {
      setSent(await api.changeKey(quote.to_scheme, password, quote.fee));
      onChanged();
    } catch (e) {
      setError(message(e));
    } finally {
      setBusy(false);
      setPassword("");
    }
  };

  if (!open) {
    return (
      <div className="border-t border-line pt-4">
        <p className="mb-3 text-slate">
          You can move this account to a different signature scheme at any time, for example if one is ever weakened.
          Your address and balance stay the same.
        </p>
        {overview?.key_change === "pending" ? (
          <Alert tone="caution">A change to {overview.new_scheme} is waiting for a block.</Alert>
        ) : (
          <Button variant="quiet" onClick={start} disabled={!overview?.connected || overview.key_missing}>
            {unfinished ? "Finish changing the signature scheme…" : "Change signature scheme…"}
          </Button>
        )}
      </div>
    );
  }

  if (sent) {
    return (
      <div className="space-y-3 border-t border-line pt-4">
        {sent.outcome === "sent" ? (
          <Alert tone="ok">
            The change is on its way and takes effect once a block confirms it, usually within a few minutes. Your
            address is the same.
          </Alert>
        ) : (
          <Alert tone="caution">{sent.message}</Alert>
        )}
        {session.has_phrase ? (
          <p className="text-slate">Your recovery phrase covers the new key too; there is nothing new to write down.</p>
        ) : (
          <Alert tone="caution">
            A new key file was added to the wallet folder. Back the folder up again now: an older backup does not
            contain the new key and will not be able to spend from this account.
          </Alert>
        )}
        <Button variant="quiet" onClick={close}>
          Done
        </Button>
      </div>
    );
  }

  if (quote) {
    return (
      <form onSubmit={confirm} className="space-y-4 border-t border-line pt-4">
        <h3 className="font-display text-base font-bold">Review the change</h3>
        <dl className="grid grid-cols-[auto_1fr] gap-x-8 gap-y-2">
          <dt className="text-slate">From</dt>
          <dd>
            <SchemeBadge name={quote.from_scheme} />
          </dd>
          <dt className="text-slate">To</dt>
          <dd>
            <SchemeBadge name={quote.to_scheme} />
          </dd>
          <dt className="text-slate">Network fee</dt>
          <dd className="font-mono tabular-nums">
            {quote.fee} {TICKER}
          </dd>
          <dt className="text-slate">Address</dt>
          <dd>Stays the same</dd>
        </dl>
        <p className="text-slate">
          {quote.resumes
            ? "This finishes the change you started earlier, using the key that was saved then."
            : "A new key is created and saved in the wallet folder, encrypted with the same password."}{" "}
          Once a block confirms the change, the old key can no longer sign for this account.
        </p>
        <Field
          label="Password, to confirm"
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          autoFocus
          error={error}
        />
        <div className="flex gap-3">
          <Button type="submit" disabled={busy || password.length === 0}>
            {busy ? "Signing and sending…" : "Change signature scheme"}
          </Button>
          <Button type="button" variant="quiet" onClick={() => !busy && close()}>
            Cancel
          </Button>
        </div>
      </form>
    );
  }

  const chosen = schemes.find((s) => s.name === scheme);
  return (
    <div className="space-y-4 border-t border-line pt-4">
      <h3 className="font-display text-base font-bold">Change signature scheme</h3>
      <label className="block">
        <span className="mb-1.5 block font-medium">New scheme</span>
        <select
          value={scheme}
          onChange={(e) => setScheme(e.target.value)}
          className="w-full rounded-lg border border-line bg-card px-3 py-2.5"
        >
          {schemes.map((s) => (
            <option key={s.name} value={s.name}>
              {s.name}
              {s.recommended ? " (recommended)" : ""}
              {s.name === session.scheme ? " (current scheme, new key)" : ""}
            </option>
          ))}
        </select>
        {chosen && <span className="mt-2 block text-slate">{chosen.note}</span>}
      </label>
      {error && <Alert>{error}</Alert>}
      <div className="flex gap-3">
        <Button onClick={review} disabled={busy || !scheme}>
          {busy ? "Preparing…" : "Review change"}
        </Button>
        <Button variant="quiet" onClick={() => !busy && close()}>
          Cancel
        </Button>
      </div>
    </div>
  );
}

/** Showing the recovery phrase again, behind the password. */
function RecoveryPhrase({ session }: { session: Session }) {
  const [asking, setAsking] = useState(false);
  const [password, setPassword] = useState("");
  const [phrase, setPhrase] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!session.has_phrase) {
    return (
      <div className="border-t border-line pt-4">
        <p className="font-medium">Recovery phrase</p>
        <p className="mt-1 text-slate">
          This wallet was made from a key file and has no recovery phrase. To get one, create a new wallet and send
          your coins to it.
        </p>
      </div>
    );
  }

  const reveal = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      setPhrase(await api.revealPhrase(password));
      setAsking(false);
    } catch (e) {
      setError(message(e));
    } finally {
      setBusy(false);
      setPassword("");
    }
  };

  return (
    <div className="space-y-3 border-t border-line pt-4">
      <p className="font-medium">Recovery phrase</p>
      {phrase ? (
        <>
          <PhraseGrid phrase={phrase} />
          <Alert tone="caution">Anyone who reads these words can take your coins. Make sure nobody is watching.</Alert>
          <Button variant="quiet" onClick={() => setPhrase(null)}>
            Hide
          </Button>
        </>
      ) : asking ? (
        <form onSubmit={reveal} className="space-y-3">
          <Field
            label="Password"
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoFocus
            error={error}
          />
          <div className="flex gap-3">
            <Button type="submit" disabled={busy || password.length === 0}>
              {busy ? "Checking…" : "Show phrase"}
            </Button>
            <Button type="button" variant="quiet" onClick={() => setAsking(false)}>
              Cancel
            </Button>
          </div>
        </form>
      ) : (
        <>
          <p className="text-slate">
            The 24 words that restore this wallet on any computer, including after a change of signature scheme.
          </p>
          <Button variant="quiet" onClick={() => setAsking(true)}>
            Show recovery phrase…
          </Button>
        </>
      )}
    </div>
  );
}

import { useCallback, useEffect, useRef, useState } from "react";
import { api, group, VERSION, type Overview, type Session } from "./api";
import { Button, Wordmark } from "./ui";
import { Accounts } from "./views/Accounts";
import { Gate } from "./views/Gate";
import { Home } from "./views/Home";
import { Receive } from "./views/Receive";
import { Send } from "./views/Send";
import { Mine, MiningNote } from "./views/Mine";
import { SettingsView } from "./views/Settings";
import { Shared } from "./views/Shared";
import { Tools } from "./views/Tools";

type Tab = "home" | "send" | "receive" | "shared" | "mine" | "tools" | "settings";

const TABS: { id: Tab; label: string }[] = [
  { id: "home", label: "Balance" },
  { id: "send", label: "Send" },
  { id: "receive", label: "Receive" },
  { id: "shared", label: "Shared" },
  { id: "mine", label: "Mine" },
  { id: "tools", label: "Tools" },
  { id: "settings", label: "Settings" },
];

export default function App() {
  const [session, setSession] = useState<Session | null | undefined>(undefined);
  const [overview, setOverview] = useState<Overview | null>(null);
  const [tab, setTab] = useState<Tab>("home");
  const [autoLocked, setAutoLocked] = useState(false);
  const [accounts, setAccounts] = useState(false);
  const wasOpen = useRef(false);
  // True while a new wallet's recovery phrase is being written down: the
  // wallet is already open underneath, but the window must stay on that step.
  const settingUp = useRef(false);

  const refresh = useCallback(async () => {
    try {
      setOverview(await api.overview());
    } catch {
      // The wallet locked between polls; the session check below picks that up.
    }
  }, []);

  // Ask the trusted side whether a wallet is open. It enforces the idle lock, and says when it has locked the wallet,
  // so that what was open is not shown until the next time of asking.
  useEffect(() => {
    // Two checks can be under way at once and be answered out of order. An answer to an earlier one than the last
    // answer taken is dropped, or a wallet that has just locked itself would be shown open again.
    let asked = 0;
    let taken = 0;
    const check = async () => {
      if (settingUp.current) return;
      const turn = ++asked;
      const current = await api.session().catch(() => null);
      if (turn < taken) return;
      taken = turn;
      if (!current && wasOpen.current) {
        setAutoLocked(true);
        setAccounts(false);
        setOverview(null);
        setTab("home");
      }
      wasOpen.current = current !== null;
      setSession(current);
    };
    check();
    const timer = setInterval(check, 5000);
    const stopListening = api.onLocked(check);
    return () => {
      clearInterval(timer);
      stopListening();
    };
  }, []);

  // While a wallet is open, keep its balance current.
  const open = session?.address;
  useEffect(() => {
    if (!open) return;
    refresh();
    const timer = setInterval(refresh, 5000);
    return () => clearInterval(timer);
  }, [open, refresh]);

  // Tell the trusted side when the user is active, at most every 20 seconds.
  useEffect(() => {
    let last = 0;
    const note = () => {
      const now = Date.now();
      if (now - last > 20_000) {
        last = now;
        api.activity().catch(() => {});
      }
    };
    window.addEventListener("pointerdown", note);
    window.addEventListener("keydown", note);
    return () => {
      window.removeEventListener("pointerdown", note);
      window.removeEventListener("keydown", note);
    };
  }, []);

  if (session === undefined) return null;

  if (session === null) {
    return (
      <>
        <Gate
          notice={autoLocked ? "The wallet locked itself after 10 minutes without activity." : null}
          hold={(on) => {
            settingUp.current = on;
          }}
          onOpen={(opened) => {
            settingUp.current = false;
            wasOpen.current = true;
            setAutoLocked(false);
            setSession(opened);
          }}
        />
        <MiningNote />
      </>
    );
  }

  const lock = async () => {
    await api.lock().catch(() => {});
    wasOpen.current = false;
    setAccounts(false);
    setOverview(null);
    setTab("home");
    setSession(null);
  };

  return (
    <div className="flex h-full flex-col">
      {/* The bar keeps the same room for a scroll bar as the page under it, so the two line up in a narrow window too.
          It never scrolls; hiding overflow is what lets it keep that room. */}
      <header className="overflow-y-hidden border-b border-line bg-card [scrollbar-gutter:stable_both-edges]">
        <div className="mx-auto flex w-full max-w-4xl items-center gap-x-3 px-6 py-3">
          <Wordmark bar />
          <nav className="flex flex-1 shrink-0 gap-0.5" aria-label="Sections">
            {TABS.map((item) => (
              <button
                key={item.id}
                onClick={() => setTab(item.id)}
                aria-current={tab === item.id ? "page" : undefined}
                className={`rounded-lg px-2 py-2 text-sm font-semibold ${
                  tab === item.id ? "bg-tint text-verdigris" : "text-slate hover:text-ink"
                }`}
              >
                {item.label}
              </button>
            ))}
          </nav>
          {overview?.connected && overview.network_test && (
            <span className="hidden shrink-0 rounded-full bg-amber/15 px-2.5 py-0.5 text-xs font-semibold text-amber min-[860px]:inline" title="Coins on this network have no value.">
              {overview.network}
            </span>
          )}
          <button
            onClick={() => setAccounts(true)}
            className="flex min-w-[5.5rem] items-center gap-1.5 rounded-lg border border-line px-3 py-2 text-sm font-semibold hover:border-slate"
            title={`Accounts (${session.name})`}
          >
            <span className="truncate">{session.name}</span>
            <span aria-hidden className="text-xs text-slate">
              ▾
            </span>
          </button>
          <Button variant="quiet" className="shrink-0 px-3" onClick={lock}>
            Lock
          </Button>
        </div>
      </header>

      {/* Room for the scroll bar is kept on both sides whether or not a page needs one, so that the
          content stays under the bar above and does not jump sideways between a short page and a long one. */}
      <main className="flex-1 overflow-y-auto [scrollbar-gutter:stable_both-edges]">
        <div className="mx-auto w-full max-w-4xl px-6 py-8">
          {tab === "home" && <Home session={session} overview={overview} go={setTab} />}
          {tab === "send" && <Send key={session.address} me={session.address} overview={overview} onSent={refresh} go={setTab} />}
          {tab === "receive" && <Receive session={session} />}
          {tab === "shared" && <Shared key={session.address} overview={overview} />}
          {tab === "mine" && <Mine overview={overview} />}
          {tab === "tools" && <Tools key={session.address} session={session} onSent={refresh} />}
          {tab === "settings" && <SettingsView session={session} overview={overview} onChanged={refresh} />}
        </div>
      </main>

      {accounts && (
        <Accounts
          session={session}
          balance={overview?.connected ? overview.balance : null}
          onRemoved={() => {
            wasOpen.current = false;
            setAccounts(false);
            setOverview(null);
            setTab("home");
            setSession(null);
          }}
          onClose={() => setAccounts(false)}
          onSwitch={(next) => {
            // Another account: nothing shown for the last one may linger.
            if (next.address !== session.address) {
              setOverview(null);
              setTab("home");
              setAccounts(false);
            }
            setSession(next);
          }}
        />
      )}

      <footer className="overflow-y-hidden border-t border-line bg-card [scrollbar-gutter:stable_both-edges]">
        <div className="mx-auto flex w-full max-w-4xl flex-wrap items-center gap-x-4 px-6 py-2 text-xs text-slate">
          <span className="font-semibold text-amber">Experimental · use at your own risk</span>
          {overview === null ? (
            <span>Contacting the node…</span>
          ) : overview.connected ? (
            <>
              <span className="flex items-center gap-1.5">
                <i className={`h-2 w-2 rounded-full ${overview.behind ? "bg-amber" : "bg-verdigris"}`} />{" "}
                {overview.behind ? "Catching up" : overview.light ? "Light mode" : "Connected"}
              </span>
              <span>Block {group(overview.height)}</span>
              <span>
                {overview.light
                  ? overview.peers > 0
                    ? "Proved against block headers"
                    : "Server not answering"
                  : `${overview.peers} ${overview.peers === 1 ? "peer" : "peers"}`}
              </span>
              <span title={`Chain id ${overview.chain_id}`}>
                {overview.network}
                {overview.chain_tag ? ` · ${overview.chain_tag}` : ` · chain id ${overview.chain_id}`}
              </span>
            </>
          ) : overview.awaiting || overview.problem?.includes("starting") || overview.problem?.includes("fetching") ? (
            // A wait that ends by itself is not a fault, and is not shown in a fault's colour.
            <span className="flex items-center gap-1.5 text-amber">
              <i className="h-2 w-2 rounded-full bg-amber" /> {overview.problem}
            </span>
          ) : (
            <span className="flex items-center gap-1.5 text-danger">
              <i className="h-2 w-2 rounded-full bg-danger" /> {overview.problem}
            </span>
          )}
          <span className="ml-auto font-mono">v{VERSION}</span>
        </div>
      </footer>
    </div>
  );
}

export type { Tab };

import type { Tab } from "../App";
import { api, coins, group, shorten, TICKER, when, type HistoryTx, type Overview, type Session } from "../api";
import { useEffect, useState } from "react";
import { AddressBlock, Alert, Button, Card, CopyButton } from "../ui";
import { useNames, type Names } from "./Contacts";
import { Waiting } from "./Waiting";

export function Home({ session, overview, go }: { session: Session; overview: Overview | null; go: (tab: Tab) => void }) {
  const offline = overview !== null && !overview.connected;
  const [shown, setShown] = useState<HistoryTx | null>(null);
  // How many waiting payments the section below lists, once it knows. The card mentions a wait only for what is not listed there.
  const [listed, setListed] = useState<number | null>(null);
  const { names } = useNames(session.address);

  // Waiting for a network to start: there is no balance and no history to show, only when it starts.
  if (offline && overview.awaiting) {
    return <Starting title={overview.awaiting.title} starts={overview.awaiting.starts} address={session.address} />;
  }
  return (
    <div className="space-y-6">
      {offline && (
        <Alert>
          {overview.problem}{" "}
          {overview.problem?.includes("starting") || overview.problem?.includes("fetching")
            ? "The balance appears in a moment."
            : "The balance cannot be shown until a node answers. Check the connection in Settings."}
        </Alert>
      )}
      {overview?.connected && overview.found_accounts.length > 0 && (
        <Alert tone="ok">
          {overview.found_accounts.length === 1 ? "Another account" : `${overview.found_accounts.length} more accounts`} of this recovery phrase{" "}
          {overview.found_accounts.length === 1 ? "was" : "were"} found on the chain and added: {overview.found_accounts.join(", ")}. Click the wallet&apos;s
          name at the top to switch.
        </Alert>
      )}
      {overview?.key_missing && (
        <Alert>
          This account now signs with a key that is not in this wallet, so payments cannot be sent from here. Its
          signing key was changed somewhere else; open the copy of the wallet that made the change.
        </Alert>
      )}
      {overview?.key_change === "pending" && (
        <Alert tone="caution">
          The change of signing key to {overview.new_scheme} is waiting for a block. Payments can be sent again once
          it is confirmed, usually within a few minutes.
        </Alert>
      )}
      {overview?.key_change === "unfinished" && (
        <Alert tone="caution">
          A change of signing key to {overview.new_scheme} was started but never reached the network. The account
          still uses its current key and works normally. You can finish the change in Settings.
        </Alert>
      )}

      <Card className="p-6 sm:p-8">
        <p className="text-sm text-slate">Balance</p>
        <p className="selectable mt-1 font-display text-5xl font-extrabold tracking-tight tabular-nums">
          {overview?.connected ? <Balance amount={overview.balance} /> : "–"}
          <span className="ml-3 text-xl font-semibold text-slate">{TICKER}</span>
        </p>
        {overview?.connected && listed !== null && overview.pending > listed && (
          <p className="mt-2 text-sm text-amber">
            {listed > 0
              ? // The section below lists the others; only the rest is said here.
                `${overview.pending - listed} more ${overview.pending - listed === 1 ? "is" : "are"} waiting for a block, sent from elsewhere or not a payment.`
              : `${overview.pending === 1 ? "1 payment is" : `${overview.pending} payments are`} waiting for a block. The balance updates when ${
                  overview.pending === 1 ? "it is" : "they are"
                } confirmed.`}
          </p>
        )}
        {overview?.connected && overview.maturing_rewards > 0 && (
          <p className="mt-2 text-sm text-slate">
            Plus <span className="selectable font-semibold tabular-nums text-ink">{coins(overview.maturing)} {TICKER}</span>{" "}
            from {overview.maturing_rewards === 1 ? "1 mined block" : `${overview.maturing_rewards} mined blocks`}, not yet
            spendable. {unlockNote(overview.unlock_in_blocks, overview.block_time_secs, overview.maturing_rewards)}
          </p>
        )}
        <div className="mt-6 flex flex-wrap gap-3">
          <Button onClick={() => go("send")} disabled={!overview?.connected}>
            Send
          </Button>
          <Button variant="quiet" onClick={() => go("receive")}>
            Receive
          </Button>
          {overview?.explorer_site && (
            <ExplorerLink what="address" id={session.address} site={overview.explorer_site} className="ml-auto self-center">
              View in explorer
            </ExplorerLink>
          )}
        </div>
      </Card>

      <Waiting overview={overview} names={names} me={session.address} onListed={setListed} />

      <section>
        <h2 className="mb-3 font-display text-lg font-bold">Activity</h2>
        {overview?.history == null ? (
          <p className="text-sm text-slate">
            Past payments are listed when an explorer address is set in Settings. Your balance does not depend on it.
          </p>
        ) : overview.history.length === 0 ? (
          <p className="text-sm text-slate">No payments yet. Share your address from Receive to get your first coins.</p>
        ) : (
          <Activity history={overview.history} me={session.address} names={names} onOpen={setShown} />
        )}
      </section>
      {shown && <Payment tx={shown} me={session.address} names={names} site={overview?.explorer_site ?? null} tip={overview?.connected ? overview.height : null} onClose={() => setShown(null)} />}
    </div>
  );
}

/** When the earliest mining reward becomes spendable, in blocks and rough time. */
function unlockNote(blocks: number, blockTimeSecs: number, rewards: number): string {
  const which = rewards === 1 ? "It unlocks" : "The first unlocks";
  if (blocks <= 1) return `${which} with the next block.`;
  const minutes = (blocks * blockTimeSecs) / 60;
  const about =
    blockTimeSecs === 0 ? "" : minutes < 90 ? `, about ${Math.round(minutes)} minutes` : `, about ${Math.round(minutes / 60)} hours`;
  return `${which} in ${blocks} blocks${about}.`;
}

/** The balance with two decimals at full size and any further digits smaller:
 *  easy to read at a glance, but never rounded and never hiding what is there. */
function Balance({ amount }: { amount: string }) {
  const [whole, fraction = ""] = coins(amount).split(".");
  return (
    <>
      {whole}.{fraction.slice(0, 2).padEnd(2, "0")}
      {fraction.length > 2 && <span className="text-2xl font-bold text-slate">{fraction.slice(2)}</span>}
    </>
  );
}

/** Opens a page of the network's public explorer in the web browser. */
function ExplorerLink({
  what,
  id,
  site,
  className = "",
  children,
}: {
  what: "address" | "tx" | "block";
  id: string;
  site: string;
  className?: string;
  children: React.ReactNode;
}) {
  return (
    <button
      type="button"
      title={`Opens ${site} in your web browser`}
      onClick={() => api.openExplorer(what, id).catch(() => {})}
      className={`text-sm font-semibold text-verdigris underline-offset-2 hover:underline ${className}`}
    >
      {children} ↗
    </button>
  );
}

/** Shown in place of a balance while the wallet waits for a network to start. */
function Starting({ title, starts, address }: { title: string; starts: number; address: string }) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);
  const left = Math.max(0, Math.floor(starts - now / 1000));
  const parts: [number, string][] = [
    [Math.floor(left / 86400), "days"],
    [Math.floor(left / 3600) % 24, "hours"],
    [Math.floor(left / 60) % 60, "minutes"],
    [left % 60, "seconds"],
  ];
  const at = new Date(starts * 1000);
  const local = new Intl.DateTimeFormat(undefined, { weekday: "long", day: "numeric", month: "long", year: "numeric", hour: "numeric", minute: "2-digit", timeZoneName: "short" }).format(at);
  return (
    <Card className="p-6 sm:p-8">
      <p className="text-sm text-slate">{left > 0 ? `${title} starts in` : `${title} is starting`}</p>
      {left > 0 ? (
        <div className="mt-3 flex gap-6" role="timer" aria-label={`${title} starts in ${parts[0][0]} days and ${parts[1][0]} hours`}>
          {parts.map(([value, unit]) => (
            <div key={unit}>
              <p className="font-display text-4xl font-extrabold tracking-tight tabular-nums">{String(value).padStart(2, "0")}</p>
              <p className="text-xs text-slate">{unit}</p>
            </div>
          ))}
        </div>
      ) : (
        <p className="mt-2 font-display text-2xl font-bold">Fetching the first block</p>
      )}
      <p className="mt-4 text-sm text-slate">{left > 0 ? `On ${local}.` : "This takes a moment. If it lasts, check your connection."}</p>
      <p className="mt-4 max-w-2xl text-sm">
        Nothing exists on {title} until then, for anyone: its first block is fixed at the start. This wallet connects by itself
        when it does. Leave it open, or open it again then.
      </p>
      <div className="mt-5">
        <p className="mb-1 text-sm text-slate">Your address on {title}, ready now</p>
        <AddressBlock address={address} />
      </div>
    </Card>
  );
}

/** How many past transactions are listed at first, and how many more each "Show earlier" adds. */
const FIRST_SHOWN = 8;
const SHOWN_MORE = 20;
/** The most a node gives of an account's history: the newest this many (ADDRESS_TXS_SHOWN in the node's
 *  explorer). A history of this length is taken to have earlier entries that are not here. */
const HISTORY_LIMIT = 50;

type Kind = "all" | "received" | "sent";

/** Past transactions, newest first: the latest few, and earlier ones when asked for, so that the page
 *  stays the same length however long the account's history grows. */
function Activity({ history, me, names, onOpen }: { history: HistoryTx[]; me: string; names: Names; onOpen: (tx: HistoryTx) => void }) {
  const [kind, setKind] = useState<Kind>("all");
  const [shown, setShown] = useState(FIRST_SHOWN);
  const cut = history.length >= HISTORY_LIMIT;
  // Only payments are received or sent. A change of signing key, and anything about a name, is listed
  // under "All" only.
  const of = kind === "all" ? history : history.filter((tx) => tx.type === "transfer" && (tx.from === me) === (kind === "sent"));
  const listed = of.slice(0, shown);
  const choose = (next: Kind) => {
    setKind(next);
    setShown(FIRST_SHOWN);
  };
  return (
    <>
      {history.length > FIRST_SHOWN && (
        <div className="mb-3 flex gap-1.5" role="group" aria-label="Which payments to list">
          {(["all", "received", "sent"] as const).map((each) => (
            <button
              key={each}
              type="button"
              aria-pressed={kind === each}
              onClick={() => choose(each)}
              className={`rounded-full border px-3 py-1 text-xs font-semibold ${kind === each ? "border-ink bg-ink text-fog" : "border-line text-slate hover:bg-tint/50"}`}
            >
              {each === "all" ? "All" : each === "received" ? "Received" : "Sent"}
            </button>
          ))}
        </div>
      )}
      {of.length === 0 ? (
        <p className="text-sm text-slate">
          {cut
            ? `None ${kind === "received" ? "received" : "sent"} among the latest ${HISTORY_LIMIT} transactions. Earlier ones are not listed here.`
            : kind === "received"
              ? "Nothing received yet."
              : "Nothing sent yet."}
        </p>
      ) : (
        <Card>
          <ul className="divide-y divide-line">
            {listed.map((tx) => (
              <Row key={tx.id} tx={tx} me={me} names={names} onOpen={() => onOpen(tx)} />
            ))}
          </ul>
          {of.length > listed.length && (
            <button type="button" onClick={() => setShown(shown + SHOWN_MORE)} className="w-full border-t border-line px-4 py-2.5 text-sm font-semibold hover:bg-tint/50">
              Show earlier <span className="font-normal text-slate">· {group(of.length - listed.length)} more</span>
            </button>
          )}
          {cut && of.length <= listed.length && (
            <p className="border-t border-line px-4 py-2.5 text-xs text-slate">
              Only the latest {HISTORY_LIMIT} transactions are listed here.
            </p>
          )}
        </Card>
      )}
    </>
  );
}

/** What a past transaction was, from this account's side. */
function describe(tx: HistoryTx, me: string, names: Names): { title: string; detail: string; amount: string | null; sent: boolean; plain: boolean } {
  const sent = tx.from === me;
  const toSelf = sent && tx.to === me;
  const who = (address: string | null) => names.get(address ?? "") ?? shorten(address ?? "", 12, 8);
  let title: string;
  let detail: string;
  let amount: string | null = null;
  // Whether the detail is words and not an address, which is set in the fixed-width face.
  let plain = false;
  if (tx.type === "rotate_key") {
    title = "Signing key changed";
    detail = `New key: ${tx.new_scheme ?? ""}`;
  } else if (tx.type === "name_commit") {
    // A reservation does not say which name: that is its purpose.
    [title, detail, plain] = ["Name reserved", "The registration shows which name", true];
  } else if (tx.type === "name_register" || tx.type === "name_renew") {
    [title, detail, plain] = [tx.type === "name_register" ? "Name registered" : "Name renewed", tx.name ?? "", true];
  } else if (tx.type === "name_transfer") {
    // The chain lets an owner hand a name to their own address; nothing changes hands then.
    title = toSelf ? "Name kept" : sent ? "Name given away" : "Name received";
    detail = toSelf ? `${tx.name ?? "A name"}, handed to this same account` : `${tx.name ?? "A name"} ${sent ? "to" : "from"} ${who(sent ? tx.to : tx.from)}`;
    plain = true;
  } else if (toSelf) {
    title = "Sent to yourself";
    detail = "Only the fee left the account";
  } else if (sent) {
    title = "Sent";
    detail = `To ${names.get(tx.to ?? "") ?? shorten(tx.to ?? "", 12, 8)}`;
    amount = `−${coins(tx.amount_coins ?? "0")}`;
  } else {
    title = "Received";
    detail = `From ${names.get(tx.from) ?? shorten(tx.from, 12, 8)}`;
    amount = `+${coins(tx.amount_coins ?? "0")}`;
  }
  return { title, detail, amount, sent, plain };
}

function Row({ tx, me, names, onOpen }: { tx: HistoryTx; me: string; names: Names; onOpen: () => void }) {
  const { title, detail, amount, sent, plain } = describe(tx, me, names);
  const named = plain || (tx.type === "transfer" && names.has(sent ? (tx.to ?? "") : tx.from) && tx.to !== tx.from);
  return (
    <li>
      <button type="button" onClick={onOpen} className="flex w-full items-center justify-between gap-4 px-4 py-3 text-left hover:bg-tint/50">
        <div className="min-w-0">
          <div className="font-semibold">{title}</div>
          <div className={`truncate text-sm text-slate ${named ? "" : "font-mono"}`}>{detail}</div>
          {tx.type === "transfer" && tx.memo && <div className="truncate text-sm text-slate">Memo: {tx.memo}</div>}
        </div>
        <div className="shrink-0 text-right">
          {amount && (
            <div className={`font-mono text-sm font-semibold tabular-nums ${sent ? "" : "text-verdigris"}`}>
              {amount} <span className="font-sans text-xs font-normal text-slate">{TICKER}</span>
            </div>
          )}
          <div className="text-[13px] text-slate">
            {when(tx.timestamp)} · block {group(tx.block_height)}
            {sent && ` · fee ${tx.fee_coins}`}
          </div>
        </div>
      </button>
    </li>
  );
}

/** Everything the wallet knows about one past transaction. */
function Payment({ tx, me, names, site, tip, onClose }: { tx: HistoryTx; me: string; names: Names; site: string | null; tip: number | null; onClose: () => void }) {
  const { title, amount, sent } = describe(tx, me, names);
  const address = (value: string) => (
    <>
      {names.has(value) && <span className="mb-1 block font-semibold">{names.get(value)}</span>}
      <AddressBlock address={value} size="text-xs" />
    </>
  );
  useEffect(() => {
    const key = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [onClose]);
  const confirmations = tip !== null && tip >= tx.block_height ? tip - tx.block_height + 1 : null;
  const line = (label: string, value: React.ReactNode) => (
    <div className="grid grid-cols-[7rem_1fr] gap-3 py-2.5">
      <dt className="text-sm text-slate">{label}</dt>
      <dd className="min-w-0 text-sm">{value}</dd>
    </div>
  );
  return (
    <div className="fixed inset-0 z-20 flex items-start justify-center overflow-y-auto bg-ink/40 p-6 pt-16" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div role="dialog" aria-modal="true" aria-label={title} className="w-full max-w-lg rounded-xl border border-line bg-card p-6 shadow-xl">
        <h2 className="font-display text-xl font-bold">{title}</h2>
        {amount && (
          <p className={`selectable mt-1 font-display text-3xl font-extrabold tabular-nums ${sent ? "" : "text-verdigris"}`}>
            {amount} <span className="text-base font-semibold text-slate">{TICKER}</span>
          </p>
        )}
        <dl className="mt-4 divide-y divide-line border-y border-line">
          {line("When", new Date(tx.timestamp * 1000).toLocaleString())}
          {line(
            "Block",
            <>
              {group(tx.block_height)}
              {confirmations !== null && (
                <span className="text-slate">
                  {" "}
                  · {group(confirmations)} {confirmations === 1 ? "confirmation" : "confirmations"}
                </span>
              )}
            </>,
          )}
          {line("From", address(tx.from))}
          {tx.to && line("To", address(tx.to))}
          {tx.type === "rotate_key" && line("New key", tx.new_scheme ?? "")}
          {tx.name && line("Name", tx.name)}
          {(tx.type === "name_register" || tx.type === "name_renew") &&
            line("Price", <span className="text-slate">The price of the name also left this account, and nobody can spend it again. It is not part of the fee shown here.</span>)}
          {line(
            "Fee",
            <span className="selectable tabular-nums">
              {tx.fee_coins} {TICKER}
              {!sent && <span className="text-slate"> · paid by the sender</span>}
            </span>,
          )}
          {tx.type === "transfer" && tx.memo && line("Memo", <span className="selectable break-words">{tx.memo}</span>)}
          {line("Transaction", <span className="selectable break-all font-mono text-xs">{tx.id}</span>)}
        </dl>
        <div className="mt-4 flex flex-wrap items-center gap-2">
          <CopyButton text={tx.id} label="Copy transaction id" />
          {tx.type === "transfer" && <CopyButton text={sent ? (tx.to ?? "") : tx.from} label={sent ? "Copy recipient" : "Copy sender"} />}
          {site && (
            <ExplorerLink what="tx" id={tx.id} site={site}>
              View in explorer
            </ExplorerLink>
          )}
          <Button variant="quiet" className="ml-auto" onClick={onClose}>
            Close
          </Button>
        </div>
      </div>
    </div>
  );
}

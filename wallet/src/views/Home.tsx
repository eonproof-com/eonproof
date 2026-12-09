import type { Tab } from "../App";
import { api, coins, group, shorten, TICKER, when, type HistoryTx, type Overview, type Session } from "../api";
import { useEffect, useState } from "react";
import { AddressBlock, Alert, Button, Card, CopyButton, SchemeBadge } from "../ui";
import { useNames, type Names } from "./Contacts";
import { Waiting } from "./Waiting";

export function Home({ session, overview, go }: { session: Session; overview: Overview | null; go: (tab: Tab) => void }) {
  const offline = overview !== null && !overview.connected;
  const [shown, setShown] = useState<HistoryTx | null>(null);
  const { names } = useNames(session.address);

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
        {overview?.connected && overview.pending > 0 && (
          <p className="mt-2 text-sm text-amber">
            {overview.pending === 1 ? "1 payment is" : `${overview.pending} payments are`} waiting for a block. The
            balance updates when {overview.pending === 1 ? "it is" : "they are"} confirmed.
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
        <div className="mt-6 border-t border-line pt-4 text-sm">
          <span className="text-slate">Signs with </span>
          <SchemeBadge name={session.scheme} />
        </div>
      </Card>

      <Waiting overview={overview} names={names} me={session.address} />

      <section>
        <h2 className="mb-3 font-display text-lg font-bold">Activity</h2>
        {overview?.history == null ? (
          <p className="text-sm text-slate">
            Past payments are listed when an explorer address is set in Settings. Your balance does not depend on it.
          </p>
        ) : overview.history.length === 0 ? (
          <p className="text-sm text-slate">No payments yet. Share your address from Receive to get your first coins.</p>
        ) : (
          <Card>
            <ul className="divide-y divide-line">
              {overview.history.map((tx) => (
                <Row key={tx.id} tx={tx} me={session.address} names={names} onOpen={() => setShown(tx)} />
              ))}
            </ul>
          </Card>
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

/** What a past transaction was, from this account's side. */
function describe(tx: HistoryTx, me: string, names: Names): { title: string; detail: string; amount: string | null; sent: boolean } {
  const sent = tx.from === me;
  const toSelf = sent && tx.to === me;
  let title: string;
  let detail: string;
  let amount: string | null = null;
  if (tx.type === "rotate_key") {
    title = "Signing key changed";
    detail = `New key: ${tx.new_scheme ?? ""}`;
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
  return { title, detail, amount, sent };
}

function Row({ tx, me, names, onOpen }: { tx: HistoryTx; me: string; names: Names; onOpen: () => void }) {
  const { title, detail, amount, sent } = describe(tx, me, names);
  const named = tx.type === "transfer" && names.has(sent ? (tx.to ?? "") : tx.from) && tx.to !== tx.from;
  return (
    <li>
      <button type="button" onClick={onOpen} className="flex w-full items-center justify-between gap-4 px-4 py-3 text-left hover:bg-tint/50">
        <div className="min-w-0">
          <div className="font-semibold">{title}</div>
          <div className={`truncate text-xs text-slate ${named ? "" : "font-mono"}`}>{detail}</div>
          {tx.type === "transfer" && tx.memo && <div className="truncate text-xs text-slate">Memo: {tx.memo}</div>}
        </div>
        <div className="shrink-0 text-right">
          {amount && (
            <div className={`font-mono text-sm font-semibold tabular-nums ${sent ? "" : "text-verdigris"}`}>
              {amount} <span className="font-sans text-xs font-normal text-slate">{TICKER}</span>
            </div>
          )}
          <div className="text-xs text-slate">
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

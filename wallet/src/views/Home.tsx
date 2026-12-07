import type { Tab } from "../App";
import { api, coins, group, shorten, TICKER, when, type HistoryTx, type Overview, type Session } from "../api";
import { Alert, Button, Card, SchemeBadge } from "../ui";

export function Home({ session, overview, go }: { session: Session; overview: Overview | null; go: (tab: Tab) => void }) {
  const offline = overview !== null && !overview.connected;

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
                <Row key={tx.id} tx={tx} me={session.address} site={overview.explorer_site} />
              ))}
            </ul>
          </Card>
        )}
      </section>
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

function Row({ tx, me, site }: { tx: HistoryTx; me: string; site: string | null }) {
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
    detail = `To ${shorten(tx.to ?? "", 12, 8)}`;
    amount = `−${coins(tx.amount_coins ?? "0")}`;
  } else {
    title = "Received";
    detail = `From ${shorten(tx.from, 12, 8)}`;
    amount = `+${coins(tx.amount_coins ?? "0")}`;
  }
  return (
    <li className="flex items-center justify-between gap-4 px-4 py-3">
      <div className="min-w-0">
        <div className="font-semibold">{title}</div>
        <div className="truncate font-mono text-xs text-slate">{detail}</div>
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
        {site && (
          <ExplorerLink what="tx" id={tx.id} site={site} className="text-xs">
            Details
          </ExplorerLink>
        )}
      </div>
    </li>
  );
}

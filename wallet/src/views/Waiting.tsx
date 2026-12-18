import { useCallback, useEffect, useState } from "react";
import { api, coins, group, shorten, TICKER, type Overview, type ReplaceQuote, type WaitingPayment } from "../api";
import { AddressBlock, Alert, Button, Card } from "../ui";
import type { Names } from "./Contacts";

/** Payments sent from this device that no block has taken yet. Each can still
 *  be replaced: by itself at a higher fee, or by a payment to this account. */
export function Waiting({ overview, names, me, onListed }: { overview: Overview | null; names: Names; me: string; onListed?: (count: number | null) => void }) {
  const [list, setList] = useState<WaitingPayment[]>([]);
  const [acting, setActing] = useState<{ payment: WaitingPayment; cancel: boolean } | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const pending = overview?.connected ? overview.pending : 0;
  const height = overview?.connected ? overview.height : 0;

  // The count the list was last asked for. Until the list has been answered for the present count,
  // nobody knows how much of what waits it shows.
  const [answeredFor, setAnsweredFor] = useState<number | null>(null);

  const refresh = useCallback(() => {
    const settle = (found: WaitingPayment[]) => (setList(found), setAnsweredFor(pending));
    api.waiting().then(settle, () => settle([]));
  }, [pending]);
  // Asked again whenever the count or the chain moves: that is when the list can have changed.
  useEffect(() => {
    if (pending > 0) refresh();
    // The answer is forgotten with the list, or a count that came back to the same number would pass for answered.
    else (setList([]), setAnsweredFor(null));
  }, [pending, height, refresh]);

  // The balance card says that something is waiting only for what this list does not show, and only once that is
  // known: a line that appeared for the length of one request and then went would move the page for nothing.
  const listed = pending === 0 ? 0 : answeredFor === pending ? list.length : null;
  useEffect(() => onListed?.(listed), [listed, onListed]);

  if (list.length === 0 && !done) return null;
  return (
    <section>
      <h2 className="mb-1 font-display text-lg font-bold">Waiting for a block</h2>
      <p className="mb-3 max-w-2xl text-sm text-slate">
        Sent, but not confirmed; the balance updates when a block includes a payment. Until then you can raise its fee to have it taken
        sooner, or cancel it.
      </p>
      {done && (
        <div className="mb-3">
          <Alert tone="ok">{done}</Alert>
        </div>
      )}
      {list.length > 0 && (
        <Card>
          <ul className="divide-y divide-line">
            {list.map((p) => (
              <li key={p.id} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-3 px-4 py-3">
                <div className="min-w-0">
                  <div className="font-semibold">
                    {p.cancels ? "Cancelling a payment" : "Sending"}
                    {!p.cancels && (
                      <span className="ml-2 font-mono text-sm tabular-nums">
                        {coins(p.amount)} <span className="font-sans text-xs font-normal text-slate">{TICKER}</span>
                      </span>
                    )}
                  </div>
                  <div className={`truncate text-sm text-slate ${p.cancels || names.has(p.to) ? "" : "font-mono"}`}>
                    {p.cancels ? "A payment to this account stands in its place; only the fee is spent" : `To ${names.get(p.to) ?? shorten(p.to, 12, 8)}`}
                  </div>
                  <div className="text-[13px] text-slate">
                    Fee {p.fee}
                    {p.blocks_left !== null && ` · ${left(p.blocks_left, overview?.block_time_secs ?? 0)}`}
                  </div>
                </div>
                <div className="flex shrink-0 gap-2">
                  <Button variant="quiet" onClick={() => (setDone(null), setActing({ payment: p, cancel: false }))}>
                    Raise fee
                  </Button>
                  {!p.cancels && (
                    <Button variant="danger" onClick={() => (setDone(null), setActing({ payment: p, cancel: true }))}>
                      Cancel payment
                    </Button>
                  )}
                </div>
              </li>
            ))}
          </ul>
        </Card>
      )}
      {acting && (
        <Replace
          payment={acting.payment}
          cancel={acting.cancel}
          me={me}
          names={names}
          onClose={() => setActing(null)}
          onDone={(message) => {
            setActing(null);
            setDone(message);
            refresh();
          }}
        />
      )}
    </section>
  );
}

/** How long a waiting payment can still be taken, in blocks and rough time. */
function left(blocks: number, blockTimeSecs: number): string {
  if (blocks === 0) return "no later block can include it";
  const hours = (blocks * blockTimeSecs) / 3600;
  const about = blockTimeSecs === 0 ? "" : hours < 1.5 ? ` (about ${Math.max(1, Math.round(hours * 60))} minutes)` : ` (about ${Math.round(hours)} hours)`;
  return `can be included for ${group(blocks)} more ${blocks === 1 ? "block" : "blocks"}${about}, then never`;
}

/** Review of a replacement: what it does, what it costs, and what it cannot promise. */
function Replace({
  payment,
  cancel,
  me,
  names,
  onClose,
  onDone,
}: {
  payment: WaitingPayment;
  cancel: boolean;
  me: string;
  names: Names;
  onClose: () => void;
  onDone: (message: string) => void;
}) {
  const [quote, setQuote] = useState<ReplaceQuote | null>(null);
  const [fee, setFee] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api.replaceQuote(payment.id, cancel).then(
      (q) => (setQuote(q), setFee(q.fee)),
      (e) => setProblem(String(e)),
    );
  }, [payment.id, cancel]);
  useEffect(() => {
    const key = (e: KeyboardEvent) => e.key === "Escape" && !busy && onClose();
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [onClose, busy]);

  const send = () => {
    setBusy(true);
    setProblem(null);
    api.replaceSend(payment.id, cancel, fee).then(
      (sent) =>
        onDone(
          sent.outcome === "unknown"
            ? (sent.message ?? "It may or may not have been taken. Watch this list.")
            : cancel
              ? "The cancellation was sent. If a block takes it before the payment, the payment never goes through."
              : `The fee was raised to ${fee} ${TICKER}.`,
        ),
      (e) => (setProblem(String(e)), setBusy(false)),
    );
  };
  const title = cancel ? "Cancel this payment" : "Raise the fee";
  const labels = ["Lowest that replaces it", "Higher", "Highest"];
  const line = (label: string, value: React.ReactNode) => (
    <div className="grid grid-cols-[7rem_1fr] gap-3 py-2.5">
      <dt className="text-sm text-slate">{label}</dt>
      <dd className="min-w-0 text-sm">{value}</dd>
    </div>
  );
  return (
    <div className="fixed inset-0 z-20 flex items-start justify-center overflow-y-auto bg-ink/40 p-6 pt-16" onMouseDown={(e) => e.target === e.currentTarget && !busy && onClose()}>
      <div role="dialog" aria-modal="true" aria-label={title} className="w-full max-w-lg rounded-xl border border-line bg-card p-6 shadow-xl">
        <h2 className="font-display text-xl font-bold">{title}</h2>
        <p className="mt-2 text-sm text-slate">
          {cancel
            ? "A payment of almost nothing to your own account is sent in its place, at a higher fee. Only one of the two can ever be confirmed. If a block has already picked up the original, it goes through anyway."
            : "The same payment is sent again at a higher fee, so miners take it sooner. Only one of the two can ever be confirmed, so it is never paid twice."}
        </p>
        {quote && (
          <>
            <dl className="mt-4 divide-y divide-line border-y border-line">
              {line(
                cancel ? "Instead of" : "Payment",
                <span className="selectable tabular-nums">
                  {coins(payment.amount)} {TICKER} to {names.get(payment.to) ?? shorten(payment.to, 12, 8)}
                </span>,
              )}
              {line(
                cancel ? "Sends" : "To",
                cancel ? (
                  <>
                    <span className="selectable tabular-nums">
                      {quote.amount} {TICKER} to this account
                    </span>
                    {quote.to !== me && <AddressBlock address={quote.to} size="text-xs" />}
                  </>
                ) : (
                  <AddressBlock address={quote.to} size="text-xs" />
                ),
              )}
              {!cancel && quote.memo && line("Memo", <span className="selectable break-words">{quote.memo}</span>)}
              {line(
                "Fee now",
                <span className="selectable tabular-nums">
                  {quote.old_fee} {TICKER}
                </span>,
              )}
            </dl>
            <fieldset className="mt-4">
              <legend className="mb-2 text-sm font-semibold">New fee</legend>
              <div className="space-y-2">
                {quote.choices.map((choice, i) => (
                  <label key={choice} className={`flex cursor-pointer items-center justify-between gap-3 rounded-lg border px-3 py-2.5 text-sm ${fee === choice ? "border-verdigris" : "border-line"}`}>
                    <span className="flex items-center gap-2">
                      <input type="radio" name="fee" checked={fee === choice} onChange={() => setFee(choice)} className="accent-verdigris" />
                      {labels[i] ?? "Higher"}
                    </span>
                    <span className="selectable font-mono tabular-nums">
                      {choice} <span className="font-sans text-xs text-slate">{TICKER}</span>
                    </span>
                  </label>
                ))}
              </div>
              <p className="mt-2 text-xs text-slate">
                {cancel ? "The fee is the whole cost of cancelling." : "The amount and the recipient do not change; only the fee does."} A higher fee puts it ahead of more of what
                is waiting.
              </p>
            </fieldset>
          </>
        )}
        {quote && fee && Number(fee) > Number(payment.amount) && !payment.cancels && (
          <div className="mt-4">
            <Alert tone="caution">
              {cancel
                ? `This fee is more than the payment itself (${coins(payment.amount)} ${TICKER}). Cancelling would cost you more than letting the payment go through.`
                : `This fee is more than the amount being sent (${coins(payment.amount)} ${TICKER}). You would pay more to send it than it is worth.`}
            </Alert>
          </div>
        )}
        {problem && (
          <div className="mt-4">
            <Alert>{problem}</Alert>
          </div>
        )}
        <div className="mt-5 flex flex-wrap justify-end gap-2">
          <Button variant="quiet" onClick={onClose} disabled={busy}>
            {cancel ? "Keep the payment" : "Close"}
          </Button>
          {quote && (
            <Button variant={cancel ? "danger" : "primary"} onClick={send} disabled={busy || !fee}>
              {busy ? "Sending…" : cancel ? "Cancel payment" : "Raise fee"}
            </Button>
          )}
        </div>
      </div>
    </div>
  );
}

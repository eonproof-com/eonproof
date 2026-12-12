import { useEffect, useState, type FormEvent } from "react";
import type { Tab } from "../App";
import { api, coins, message, shorten, TICKER, type Overview, type Quote, type Sent } from "../api";
import { AddressBlock, Alert, Button, Card, CopyButton, Field } from "../ui";
import { AddressBook, useNames } from "./Contacts";

/** Sending is three steps: fill in, review what will be signed, then the result. */
export function Send({ me, overview, onSent, go }: { me: string; overview: Overview | null; onSent: () => void; go: (tab: Tab) => void }) {
  const { contacts, setContacts, accounts, names } = useNames(me);
  const [saveAs, setSaveAs] = useState("");
  const [saveProblem, setSaveProblem] = useState<string | null>(null);
  const [to, setTo] = useState("");
  const [amount, setAmount] = useState("");
  const [memo, setMemo] = useState("");
  const [addressOk, setAddressOk] = useState<boolean | null>(null);
  const [quote, setQuote] = useState<Quote | null>(null);
  /** The registered name the recipient was typed as, if it was. */
  const [viaName, setViaName] = useState<string | null>(null);
  const [sent, setSent] = useState<Sent | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const text = to.trim();
    if (!text) {
      setAddressOk(null);
      return;
    }
    let current = true;
    api.checkAddress(text).then((ok) => current && setAddressOk(ok));
    return () => {
      current = false;
    };
  }, [to]);

  const memoBytes = new TextEncoder().encode(memo.trim()).length;
  const memoOk = memoBytes <= 80;
  const amountOk = /^(\d+\.?\d{0,8}|\.\d{1,8})$/.test(amount.trim()) && Number(amount) > 0;

  const review = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      // A name is looked up now; what is paid, and shown whole for review, is the address it leads to.
      const who = await api.resolveRecipient(to);
      setViaName(who.name);
      setQuote(await api.quotePayment(who.address, amount, memo));
    } catch (e) {
      setError(message(e));
    } finally {
      setBusy(false);
    }
  };

  const confirm = async () => {
    if (!quote) return;
    setBusy(true);
    setError(null);
    try {
      setSent(await api.sendPayment(quote.to, quote.amount, quote.fee, quote.memo));
      onSent();
    } catch (e) {
      setError(message(e));
    } finally {
      setBusy(false);
    }
  };

  const reset = () => {
    setTo("");
    setAmount("");
    setMemo("");
    setQuote(null);
    setViaName(null);
    setSent(null);
    setError(null);
    setSaveAs("");
    setSaveProblem(null);
  };

  if (sent && quote) {
    return (
      <div className="space-y-6">
        <h1 className="font-display text-2xl font-bold">{sent.outcome === "sent" ? "Payment sent" : "Payment may have been sent"}</h1>
        {sent.outcome === "sent" ? (
          <Alert tone="ok">
            {coins(quote.amount)} {TICKER} is on its way. It is final once a block confirms it, usually within a few
            minutes.
          </Alert>
        ) : (
          <Alert tone="caution">{sent.message}</Alert>
        )}
        <Card className="space-y-3 p-6">
          <p className="text-sm text-slate">Transaction id</p>
          <p className="selectable font-mono text-xs break-all">{sent.id}</p>
          <CopyButton text={sent.id} label="Copy id" />
        </Card>
        {quote.to !== me && !names.has(quote.to) && (
          <Card className="p-6">
            <form
              className="space-y-3"
              onSubmit={(e) => {
                e.preventDefault();
                setSaveProblem(null);
                api.contactSave(saveAs, quote.to).then(setContacts, (e) => setSaveProblem(message(e)));
              }}
            >
              <Field
                label="Save this address to pay it again"
                value={saveAs}
                onChange={(e) => setSaveAs(e.target.value)}
                maxLength={32}
                placeholder="Who or what it is"
                error={saveProblem}
              />
              <Button type="submit" variant="quiet" disabled={!saveAs.trim()}>
                Save to address book
              </Button>
            </form>
          </Card>
        )}
        {names.has(quote.to) && saveAs && <Alert tone="ok">Saved as {names.get(quote.to)}.</Alert>}
        <div className="flex gap-3">
          <Button onClick={() => go("home")}>Back to balance</Button>
          <Button variant="quiet" onClick={reset}>
            Send another
          </Button>
        </div>
      </div>
    );
  }

  if (quote) {
    return (
      <div className="space-y-6">
        <div>
          <h1 className="font-display text-2xl font-bold">Review payment</h1>
          <p className="mt-1 text-slate">A payment cannot be reversed. Check the address against the one you were given.</p>
        </div>
        <Card className="divide-y divide-line">
          <div className="p-5">
            <p className="mb-2 text-sm text-slate">To{names.has(quote.to) && <span className="font-semibold text-ink"> {names.get(quote.to)}</span>}</p>
            <AddressBlock address={quote.to} />
            {viaName && (
              <p className="mt-3 text-sm text-amber">
                The name <span className="font-mono font-semibold">{viaName}</span> leads to this address now. A name can change
                hands, so if you have paid it before, check that the address is the one you expect.
              </p>
            )}
          </div>
          {quote.memo && (
            <div className="p-5">
              <p className="mb-2 text-sm text-slate">Memo (anyone can read it)</p>
              <p className="selectable font-mono text-sm break-all">{quote.memo}</p>
            </div>
          )}
          <dl className="grid grid-cols-[auto_1fr] gap-x-8 gap-y-2 p-5 text-sm">
            <dt className="text-slate">Amount</dt>
            <dd className="text-right font-mono tabular-nums">{coins(quote.amount)}</dd>
            <dt className="text-slate">Network fee</dt>
            <dd className="text-right font-mono tabular-nums">{quote.fee}</dd>
            {quote.opens_account && (
              <>
                <dt className="text-slate">Opening the account</dt>
                <dd className="text-right font-mono tabular-nums">{quote.opens_account}</dd>
              </>
            )}
            <dt className="font-semibold">Total</dt>
            <dd className="text-right font-mono font-semibold tabular-nums">
              {coins(quote.total)} {TICKER}
            </dd>
            <dt className="text-slate">Balance afterwards</dt>
            <dd className="text-right font-mono tabular-nums text-slate">{coins(quote.balance_after)}</dd>
          </dl>
          {quote.opens_account && (
            <p className="p-5 text-sm text-slate">
              This address has never held coins, so the payment also opens its account on the chain. That costs{" "}
              {quote.opens_account} {TICKER} this once and is destroyed; it is not paid to anyone. Later payments to the same
              address cost only the fee.
            </p>
          )}
          {quote.first_payment && (
            <p className="p-5 text-sm text-slate">
              This is the account's first payment, so it also publishes its public key. That is normal and makes the
              fee slightly higher this once.
            </p>
          )}
        </Card>
        {error && <Alert>{error}</Alert>}
        <div className="flex gap-3">
          <Button onClick={confirm} disabled={busy}>
            {busy ? "Signing and sending…" : `Send ${coins(quote.amount)} ${TICKER}`}
          </Button>
          <Button
            variant="quiet"
            disabled={busy}
            onClick={() => {
              setQuote(null);
              setError(null);
            }}
          >
            Change
          </Button>
        </div>
      </div>
    );
  }

  const known = names.get(to.trim());
  // Shaped like a registered name: whether anyone holds it is found out on review.
  const isName = /^(?!.*--)[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$/.test(to.trim().toLowerCase());
  return (
    <div className="space-y-10">
    <form onSubmit={review} className="space-y-6">
      <div>
        <h1 className="font-display text-2xl font-bold">Send</h1>
        {overview?.connected && (
          <p className="mt-1 text-slate">
            Available: {coins(overview.balance)} {TICKER}
          </p>
        )}
      </div>
      <Card className="space-y-5 p-6">
        <Field
          label="Recipient address or name"
          mono
          value={to}
          onChange={(e) => setTo(e.target.value)}
          placeholder="Paste the address, or type a name"
          error={addressOk === false && !isName ? "This is not a valid address or name. One wrong character is enough; compare it with the original." : null}
          hint={
            addressOk
              ? known
                ? `Saved as ${known}. The whole address is shown again before you send.`
                : "The address is well formed and its checksum matches."
              : isName
                ? "A name. The address it leads to now is looked up and shown before you send."
                : "Paste the address you were given, or type a registered name."
          }
        />
        {(contacts.length > 0 || accounts.length > 0) && (
          <label className="-mt-2 block">
            <span className="sr-only">Choose a saved address</span>
            <select
              className="w-full rounded-lg border border-line bg-card px-3 py-2.5 text-sm text-ink"
              value=""
              onChange={(e) => e.target.value && setTo(e.target.value)}
            >
              <option value="">Or choose a saved address…</option>
              {contacts.length > 0 && (
                <optgroup label="Address book">
                  {contacts.map((c) => (
                    <option key={c.address} value={c.address}>
                      {c.name} · {shorten(c.address)}
                    </option>
                  ))}
                </optgroup>
              )}
              {accounts.length > 0 && (
                <optgroup label="Your other accounts">
                  {accounts.map((c) => (
                    <option key={c.address} value={c.address}>
                      {c.name} · {shorten(c.address)}
                    </option>
                  ))}
                </optgroup>
              )}
            </select>
          </label>
        )}
        <Field
          label={`Amount in ${TICKER}`}
          inputMode="decimal"
          value={amount}
          onChange={(e) => setAmount(e.target.value)}
          placeholder="0.0"
          error={amount.trim() && !amountOk ? "Enter a number greater than zero with at most 8 decimal places." : null}
          hint="The network fee is added on top and shown before anything is sent."
        />
        <Field
          label="Memo (optional)"
          value={memo}
          onChange={(e) => setMemo(e.target.value)}
          placeholder="Order number or deposit tag"
          error={memoOk ? null : `A memo holds at most 80 bytes; this is ${memoBytes}.`}
          hint="Needed when the recipient asks for one, as exchanges do. It is public: never put anything private here."
        />
      </Card>
      {error && <Alert>{error}</Alert>}
      <Button type="submit" disabled={busy || !(addressOk || isName) || !amountOk || !memoOk || !overview?.connected}>
        {busy ? "Preparing…" : "Review payment"}
      </Button>
    </form>
    <AddressBook
      contacts={contacts}
      onChange={setContacts}
      onUse={(address) => {
        setTo(address);
        window.scrollTo({ top: 0 });
        document.querySelector("main")?.scrollTo({ top: 0, behavior: "smooth" });
      }}
    />
    </div>
  );
}

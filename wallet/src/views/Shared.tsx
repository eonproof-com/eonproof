import { useCallback, useEffect, useState, type FormEvent, type ReactNode } from "react";
import { api, coins, group, message, shorten, TICKER, type Holder, type Overview, type Sent, type SharedAccount, type SharedStatus, type SigningRequest } from "../api";
import { AddressBlock, Alert, Button, Card, CopyButton, Field } from "../ui";

type Doing =
  | { step: "list" }
  | { step: "new" }
  | { step: "pay"; account: SharedAccount }
  | { step: "paste" }
  | { step: "request"; request: SigningRequest; fresh: boolean }
  | { step: "sent"; sent: Sent; request: SigningRequest };

/**
 * Shared accounts: an account that any k of n holders control. Keys and
 * half-signed transactions pass between the holders as text, by whatever
 * means they like; nothing in them is secret.
 */
export function Shared({ overview }: { overview: Overview | null }) {
  const [doing, setDoing] = useState<Doing>({ step: "list" });
  const [accounts, setAccounts] = useState<SharedAccount[] | null>(null);
  const [myKey, setMyKey] = useState("");
  const load = useCallback(() => {
    api.sharedList().then(setAccounts, () => setAccounts([]));
  }, []);
  useEffect(() => {
    load();
    api.myPublicKey().then(setMyKey, () => {});
  }, [load]);
  const home = () => {
    load();
    setDoing({ step: "list" });
  };

  if (doing.step === "new") return <NewAccount myKey={myKey} onDone={home} />;
  if (doing.step === "pay") return <Pay account={doing.account} onBack={home} onPrepared={(request) => setDoing({ step: "request", request, fresh: true })} />;
  if (doing.step === "paste") return <Paste onBack={home} onRead={(request) => setDoing({ step: "request", request, fresh: false })} />;
  if (doing.step === "request")
    return (
      <Request
        request={doing.request}
        fresh={doing.fresh}
        onChange={(request) => setDoing({ step: "request", request, fresh: false })}
        onSent={(sent) => setDoing({ step: "sent", sent, request: doing.request })}
        onBack={home}
      />
    );
  if (doing.step === "sent")
    return (
      <div className="space-y-6">
        <h1 className="font-display text-2xl font-bold">{doing.sent.outcome === "sent" ? "Transaction sent" : "Transaction may have been sent"}</h1>
        {doing.sent.outcome === "sent" ? (
          <Alert tone="ok">It is final once a block confirms it, usually within a few minutes. The other holders need do nothing more.</Alert>
        ) : (
          <Alert tone="caution">{doing.sent.message}</Alert>
        )}
        <Card className="space-y-3 p-6">
          <p className="text-sm text-slate">Transaction id</p>
          <p className="selectable font-mono text-xs break-all">{doing.sent.id}</p>
          <CopyButton text={doing.sent.id} label="Copy id" />
        </Card>
        <Button onClick={home}>Back to shared accounts</Button>
      </div>
    );

  return (
    <div className="space-y-8">
      <div>
        <h1 className="font-display text-2xl font-bold">Shared accounts</h1>
        <p className="mt-1 text-slate">
          An account that several people hold together: any 2 of 3, say, must sign before it pays. No one of them can move the coins alone, and
          losing one key does not lose the account.
        </p>
      </div>

      <section className="space-y-3">
        {accounts === null ? null : accounts.length === 0 ? (
          <Card className="p-6">
            <p className="text-sm text-slate">
              This wallet is not part of a shared account yet. To make one, every holder sends the others their public key (below), and each enters
              the same keys in their own wallet.
            </p>
          </Card>
        ) : (
          accounts.map((account) => <AccountCard key={account.address} account={account} connected={overview?.connected ?? false} onPay={() => setDoing({ step: "pay", account })} onChanged={load} />)
        )}
        <div className="flex flex-wrap gap-3">
          <Button onClick={() => setDoing({ step: "new" })}>New shared account</Button>
          <Button variant="quiet" onClick={() => setDoing({ step: "paste" })}>
            Sign or send a transaction
          </Button>
        </div>
      </section>

      <section className="space-y-3">
        <h2 className="font-display text-lg font-bold">This wallet&apos;s public key</h2>
        <Card className="space-y-3 p-6">
          <p className="text-sm text-slate">
            Give this to the people you will share an account with. It is safe to send by any means: it lets them make a shared account with you,
            and nothing else. It cannot spend anything.
          </p>
          <p className="selectable font-mono text-xs break-all text-slate">{myKey ? shorten(myKey, 48, 24) : "…"}</p>
          {myKey && <CopyButton text={myKey} label="Copy public key" />}
        </Card>
      </section>
    </div>
  );
}

function Holders({ holders, signing = false }: { holders: Holder[]; signing?: boolean }) {
  return (
    <ul className="divide-y divide-line text-sm">
      {holders.map((holder) => (
        <li key={holder.position} className="flex items-center gap-3 py-2">
          <span className="w-12 shrink-0 text-slate">Key {holder.position}</span>
          <span className="selectable min-w-0 flex-1 truncate font-mono text-xs" title={`${holder.scheme} ${holder.digest}`}>
            {shorten(holder.digest, 12, 8)}
          </span>
          {holder.mine && <span className="rounded-full bg-tint px-2.5 py-0.5 text-xs font-semibold text-verdigris">This wallet</span>}
          {signing && <span className={`w-20 shrink-0 text-right text-xs font-semibold ${holder.signed ? "text-verdigris" : "text-slate"}`}>{holder.signed ? "Signed" : "Not yet"}</span>}
        </li>
      ))}
    </ul>
  );
}

function AccountCard({ account, connected, onPay, onChanged }: { account: SharedAccount; connected: boolean; onPay: () => void; onChanged: () => void }) {
  const [status, setStatus] = useState<SharedStatus | null>(null);
  const [open, setOpen] = useState(false);
  const [forgetting, setForgetting] = useState(false);
  useEffect(() => {
    if (!connected) return;
    const ask = () => api.sharedStatus(account.name).then(setStatus, () => {});
    ask();
    const timer = setInterval(ask, 10_000);
    return () => clearInterval(timer);
  }, [account.name, connected]);
  const closed = status !== null && status.height + 1 < status.opens_at;
  return (
    <Card className="space-y-4 p-6">
      <div className="flex flex-wrap items-baseline justify-between gap-3">
        <h2 className="font-display text-lg font-bold">{account.name}</h2>
        <span className="text-sm text-slate">
          Any {account.threshold} of {account.holders.length} holders sign
        </span>
      </div>
      <p className="selectable font-display text-3xl font-extrabold tabular-nums">
        {status ? coins(status.balance) : "–"} <span className="text-base font-semibold text-slate">{TICKER}</span>
      </p>
      {status !== null && status.pending > 0 && <p className="text-sm text-amber">A transaction from this account is waiting for a block.</p>}
      {closed && (
        <Alert tone="caution">
          This network accepts payments from shared accounts from block {group(status.opens_at)}; it is at block {group(status.height)} now. Coins
          can be received before then, not sent.
        </Alert>
      )}
      <AddressBlock address={account.address} />
      <div className="flex flex-wrap gap-2">
        <Button onClick={onPay} disabled={!connected || closed}>
          Pay from it
        </Button>
        <CopyButton text={account.address} label="Copy address" />
        <Button variant="quiet" onClick={() => setOpen(!open)}>
          {open ? "Hide holders" : "Holders and keys"}
        </Button>
      </div>
      {open && (
        <div className="space-y-3 border-t border-line pt-4">
          <Holders holders={account.holders} />
          <p className="text-sm text-slate">
            Another holder sets this account up with these same keys and the number {account.threshold}. Keep a copy of the keys: all of them are
            needed to spend, not only those of the holders who sign.
          </p>
          <div className="flex flex-wrap gap-2">
            <CopyButton text={account.keys.join("\n")} label="Copy all keys" />
            {forgetting ? (
              <>
                <Button
                  variant="danger"
                  onClick={async () => {
                    await api.sharedRemove(account.name).catch(() => {});
                    onChanged();
                  }}
                >
                  Forget it on this computer
                </Button>
                <Button variant="quiet" onClick={() => setForgetting(false)}>
                  Keep
                </Button>
              </>
            ) : (
              <Button variant="quiet" onClick={() => setForgetting(true)}>
                Forget
              </Button>
            )}
          </div>
          {forgetting && <p className="text-sm text-slate">Nothing on the chain changes. The same keys and number bring the account back.</p>}
        </div>
      )}
    </Card>
  );
}

function Area({ label, hint, value, onChange, rows = 6, error }: { label: string; hint?: ReactNode; value: string; onChange: (text: string) => void; rows?: number; error?: string | null }) {
  return (
    <label className="block">
      <span className="mb-1.5 block text-sm font-medium">{label}</span>
      <textarea
        value={value}
        onChange={(e) => onChange(e.target.value)}
        rows={rows}
        autoComplete="off"
        autoCorrect="off"
        autoCapitalize="off"
        spellCheck={false}
        className={`selectable w-full rounded-lg border bg-card px-3 py-2.5 font-mono text-xs break-all ${error ? "border-danger" : "border-line"}`}
      />
      {error ? <span className="mt-1.5 block text-sm text-danger">{error}</span> : hint && <span className="mt-1.5 block text-sm text-slate">{hint}</span>}
    </label>
  );
}

function NewAccount({ myKey, onDone }: { myKey: string; onDone: () => void }) {
  const [name, setName] = useState("");
  const [keys, setKeys] = useState(myKey ? `${myKey}\n` : "");
  const [threshold, setThreshold] = useState("2");
  const [preview, setPreview] = useState<SharedAccount | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const list = () => keys.split(/\s+/).filter(Boolean);
  const check = async (event: FormEvent) => {
    event.preventDefault();
    setProblem(null);
    try {
      setPreview(await api.sharedPreview(Number(threshold) || 0, list()));
    } catch (e) {
      setProblem(message(e));
    }
  };
  const save = async () => {
    setProblem(null);
    try {
      await api.sharedAdd(name.trim(), Number(threshold) || 0, list());
      onDone();
    } catch (e) {
      setProblem(message(e));
    }
  };

  if (preview) {
    return (
      <div className="space-y-6">
        <div>
          <h1 className="font-display text-2xl font-bold">Check the address with the other holders</h1>
          <p className="mt-1 text-slate">
            Every holder should see this same address in their own wallet before any coins are sent to it. A different address means someone
            entered a different key or number.
          </p>
        </div>
        <Card className="space-y-4 p-6">
          <AddressBlock address={preview.address} size="text-base" />
          <p className="text-sm text-slate">
            Any {preview.threshold} of these {preview.holders.length} keys can spend from it.
          </p>
          <Holders holders={preview.holders} />
        </Card>
        {!preview.mine && <Alert>None of these keys is this wallet&apos;s. Go back and add this wallet&apos;s own public key.</Alert>}
        {problem && <Alert>{problem}</Alert>}
        <div className="flex gap-3">
          <Button onClick={save} disabled={!preview.mine || !name.trim()}>
            Save shared account
          </Button>
          <Button variant="quiet" onClick={() => setPreview(null)}>
            Back
          </Button>
        </div>
      </div>
    );
  }

  return (
    <form onSubmit={check} className="space-y-6">
      <div>
        <h1 className="font-display text-2xl font-bold">New shared account</h1>
        <p className="mt-1 text-slate">
          Collect a public key from every holder, yourself included. Nothing is created on the network: the keys and the number below simply
          give an address, the same one for everyone who enters them.
        </p>
      </div>
      <Card className="space-y-5 p-6">
        <Field label="Name" value={name} onChange={(e) => setName(e.target.value)} maxLength={32} hint="Only for you, on this computer." autoFocus />
        <Area
          label="Every holder's public key, one per line"
          value={keys}
          onChange={setKeys}
          rows={8}
          hint="2 to 8 keys. This wallet's own key is already in. The order does not matter."
        />
        <Field
          label="How many holders must sign a payment"
          type="number"
          min={1}
          max={8}
          value={threshold}
          onChange={(e) => setThreshold(e.target.value)}
          hint="For three holders, 2 is usual: any two can pay, and one lost key does not lock the account."
        />
      </Card>
      {problem && <Alert>{problem}</Alert>}
      <div className="flex gap-3">
        <Button type="submit" disabled={!name.trim()}>
          Show the address
        </Button>
        <Button type="button" variant="quiet" onClick={onDone}>
          Cancel
        </Button>
      </div>
    </form>
  );
}

function Pay({ account, onBack, onPrepared }: { account: SharedAccount; onBack: () => void; onPrepared: (request: SigningRequest) => void }) {
  const [to, setTo] = useState("");
  const [amount, setAmount] = useState("");
  const [memo, setMemo] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setProblem(null);
    try {
      onPrepared(await api.sharedPrepare(account.name, to, amount, memo));
    } catch (e) {
      setProblem(message(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <form onSubmit={submit} className="space-y-6">
      <div>
        <h1 className="font-display text-2xl font-bold">Pay from {account.name}</h1>
        <p className="mt-1 text-slate">
          This prepares the payment. Nothing is sent until {account.threshold} of the {account.holders.length} holders have signed it.
        </p>
      </div>
      <Card className="space-y-5 p-6">
        <Field label="To" mono value={to} onChange={(e) => setTo(e.target.value)} placeholder="ep…" autoFocus />
        <Field label={`Amount (${TICKER})`} value={amount} onChange={(e) => setAmount(e.target.value)} inputMode="decimal" placeholder="0.0" />
        <Field label="Memo (optional)" value={memo} onChange={(e) => setMemo(e.target.value)} hint="One line, public, stored with the payment." />
      </Card>
      {problem && <Alert>{problem}</Alert>}
      <div className="flex gap-3">
        <Button type="submit" disabled={busy || !to.trim() || !amount.trim()}>
          {busy ? "Preparing…" : "Prepare payment"}
        </Button>
        <Button type="button" variant="quiet" onClick={onBack}>
          Cancel
        </Button>
      </div>
    </form>
  );
}

function Paste({ onBack, onRead }: { onBack: () => void; onRead: (request: SigningRequest) => void }) {
  const [text, setText] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const read = async (event: FormEvent) => {
    event.preventDefault();
    setProblem(null);
    try {
      onRead(await api.requestView(text));
    } catch (e) {
      setProblem(message(e));
    }
  };
  return (
    <form onSubmit={read} className="space-y-6">
      <div>
        <h1 className="font-display text-2xl font-bold">Sign or send a transaction</h1>
        <p className="mt-1 text-slate">Paste the transaction another holder passed to you. You will see exactly what it does before anything is signed.</p>
      </div>
      <Card className="p-6">
        <Area label="Transaction to sign" value={text} onChange={setText} rows={10} error={problem} />
      </Card>
      <div className="flex gap-3">
        <Button type="submit" disabled={!text.trim()}>
          Read it
        </Button>
        <Button type="button" variant="quiet" onClick={onBack}>
          Cancel
        </Button>
      </div>
    </form>
  );
}

function Request({
  request,
  fresh,
  onChange,
  onSent,
  onBack,
}: {
  request: SigningRequest;
  /** Just prepared here, as opposed to pasted in. */
  fresh: boolean;
  onChange: (request: SigningRequest) => void;
  onSent: (sent: Sent) => void;
  onBack: () => void;
}) {
  const [password, setPassword] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const run = async (work: () => Promise<void>) => {
    setBusy(true);
    setProblem(null);
    try {
      await work();
    } catch (e) {
      setProblem(message(e));
    } finally {
      setBusy(false);
    }
  };
  const row = (label: string, value: ReactNode) => (
    <div className="grid grid-cols-[7rem_1fr] gap-3 p-5">
      <dt className="text-sm text-slate">{label}</dt>
      <dd className="min-w-0 text-sm">{value}</dd>
    </div>
  );
  const missing = request.needed - request.signed;
  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl font-bold">{request.kind === "payment" ? "Payment from a shared account" : "Change of a shared account's keys"}</h1>
        <p className="mt-1 text-slate">
          {request.complete
            ? "It has every signature it needs. Sending cannot be undone."
            : `Signing approves exactly what is shown here and cannot be taken back once it is sent. ${missing} more ${missing === 1 ? "signature is" : "signatures are"} needed.`}
        </p>
      </div>
      <Card>
        <dl className="divide-y divide-line">
          {row(
            "From",
            <>
              {request.from_name && <span className="mb-1 block font-semibold">{request.from_name}</span>}
              <AddressBlock address={request.from} size="text-xs" />
              {!request.from_name && <span className="mt-1 block text-amber">This account is not saved in this wallet. Sign only if you know it.</span>}
            </>,
          )}
          {request.to && row("To", <AddressBlock address={request.to} />)}
          {request.amount &&
            row(
              "Amount",
              <span className="selectable font-display text-2xl font-extrabold tabular-nums">
                {coins(request.amount)} <span className="text-sm font-semibold text-slate">{TICKER}</span>
              </span>,
            )}
          {request.memo && row("Memo", <span className="selectable break-words">{request.memo}</span>)}
          {request.new_key && row("New keys", `The account will answer to a new key: ${request.new_key}.`)}
          {row(
            "Fee",
            <span className="selectable tabular-nums">
              {request.fee} {TICKER}
            </span>,
          )}
          {row("Number", `${request.number}. It must be sent before the account sends anything else.`)}
          {row(
            "Signatures",
            <>
              <span className="mb-1 block">
                {request.signed} of {request.needed} needed
              </span>
              <Holders holders={request.holders} signing />
            </>,
          )}
        </dl>
      </Card>

      {problem && <Alert>{problem}</Alert>}

      {request.can_sign && (
        <Card className="p-6">
          <form
            className="space-y-4"
            onSubmit={(e) => {
              e.preventDefault();
              run(async () => {
                onChange(await api.requestSign(request.text, password));
                setPassword("");
              });
            }}
          >
            <Field label="This wallet's password, to sign" type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
            <Button type="submit" disabled={busy || !password}>
              {busy ? "Signing…" : "Sign"}
            </Button>
          </form>
        </Card>
      )}

      {!request.complete && !request.can_sign && (
        <Alert tone="caution">
          {request.signed > 0 || !fresh ? "Pass this transaction to another holder to sign." : "This wallet cannot sign this transaction."} It is not
          secret: send it however you like.
        </Alert>
      )}
      {!request.complete && request.can_sign && fresh && <p className="text-sm text-slate">Sign it yourself first, or pass it on unsigned for another holder to start.</p>}

      <div className="flex flex-wrap gap-3">
        {request.complete && (
          <Button disabled={busy} onClick={() => run(async () => onSent(await api.requestSend(request.text)))}>
            {busy ? "Sending…" : "Send it"}
          </Button>
        )}
        <CopyButton text={request.text} label={request.complete ? "Copy transaction" : "Copy to pass on"} />
        <Button variant="quiet" onClick={() => !busy && onBack()}>
          Close
        </Button>
      </div>
    </div>
  );
}

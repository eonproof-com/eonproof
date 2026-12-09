import { useCallback, useEffect, useState } from "react";
import { api, group, message, shorten, TICKER, type MiningStatus, type Overview } from "../api";
import { Alert, Button, Card, Switch } from "../ui";

type Choice = { cpu: boolean; gpu: boolean; threads: number; pooled: boolean; pool: string };

/** True if `at` reads as a pool's address: a name and a port. */
const poolAddress = (at: string) => /^[A-Za-z0-9.\-[\]:]{1,253}:\d{1,5}$/.test(at.trim());

/** A hash rate in the unit that keeps it readable. */
export function rate(perSecond: number): string {
  if (perSecond >= 1e9) return `${(perSecond / 1e9).toFixed(2)} GH/s`;
  if (perSecond >= 1e6) return `${(perSecond / 1e6).toFixed(1)} MH/s`;
  if (perSecond >= 1e3) return `${(perSecond / 1e3).toFixed(0)} kH/s`;
  return `${perSecond.toFixed(0)} H/s`;
}

function about(seconds: number): string {
  const say = (n: number, unit: string) => `${Math.round(n)} ${unit}${Math.round(n) === 1 ? "" : "s"}`;
  if (seconds < 90) return say(Math.max(seconds, 1), "second");
  if (seconds < 90 * 60) return say(seconds / 60, "minute");
  if (seconds < 36 * 3600) return say(seconds / 3600, "hour");
  if (seconds < 400 * 86400) return say(seconds / 86400, "day");
  return say(seconds / (365 * 86400), "year");
}

/** Polls the miner. Used by the Mine screen and by the note on the lock screen. */
export function useMining(everyMs = 2000): [MiningStatus | null, () => Promise<void>] {
  const [status, setStatus] = useState<MiningStatus | null>(null);
  const refresh = useCallback(async () => {
    try {
      setStatus(await api.miningStatus());
    } catch {
      // Keep the last reading; the next poll tries again.
    }
  }, []);
  useEffect(() => {
    refresh();
    const timer = setInterval(refresh, everyMs);
    return () => clearInterval(timer);
  }, [refresh, everyMs]);
  return [status, refresh];
}

export function Mine({ overview }: { overview: Overview | null }) {
  const [status, refresh] = useMining();
  // The switches as the user last set them; null until the first reading arrives.
  const [choice, setChoice] = useState<Choice | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (status && !choice) setChoice({ cpu: status.cpu, gpu: status.gpu, threads: status.threads, pooled: status.pool !== "", pool: status.pool });
  }, [status, choice]);

  if (!status || !choice) return null;

  const run = async (action: () => Promise<unknown>) => {
    setBusy(true);
    setError(null);
    try {
      await action();
    } catch (e) {
      setError(message(e));
    }
    await refresh();
    setBusy(false);
  };

  // A change made while mining takes effect at once.
  const start = (next: Choice) => api.startMining(next.cpu, next.gpu, next.threads, next.pooled ? next.pool.trim() : "");
  const change = (next: Choice) => {
    setChoice(next);
    if (!status.mining) return;
    if (!next.cpu && !next.gpu) run(() => api.stopMining());
    else run(() => start(next));
  };

  // While mining, what is running decides; otherwise what is chosen.
  const pooled = status.mining ? isPooled(status) : choice.pooled;
  // Alone, the work comes from the built-in node. A pool hands out its own.
  const ready = choice.pooled ? poolAddress(choice.pool) : status.node === "running";
  const total = status.cpu_rate + status.gpu_rate;
  const working = status.mining && status.phase === "mining";

  return (
    <div className="space-y-6">
      <h1 className="font-display text-2xl font-bold">Mine</h1>

      {!pooled && status.node === "off" && (
        <Alert tone="caution">
          Mining alone uses the built-in node. Turn it on in Settings, under Connection, or mine with a pool below.
        </Alert>
      )}
      {!pooled && status.node === "light" && (
        <Alert tone="caution">
          Mining alone needs the whole chain, and in light mode the wallet keeps only block headers. Turn light mode
          off in Settings, under Connection, or mine with a pool below.
        </Alert>
      )}
      {!pooled && status.node === "failed" && <Alert>{status.node_problem}</Alert>}
      {status.mining && status.pool_problem && (
        <Alert tone="caution">The pool is giving no work: {status.pool_problem}. The wallet keeps trying.</Alert>
      )}
      {error && <Alert>{error}</Alert>}

      <Card className="p-6 sm:p-8">
        <p className="text-sm text-slate">{headline(status)}</p>
        <p className="mt-1 font-display text-5xl font-extrabold tracking-tight tabular-nums">
          {working ? rate(total) : "–"}
        </p>
        <p className="mt-2 min-h-10 text-sm text-slate">{detail(status)}</p>
        <div className="mt-6 flex flex-wrap items-center gap-3">
          {status.mining ? (
            <Button variant="quiet" disabled={busy} onClick={() => run(() => api.stopMining())}>
              Stop mining
            </Button>
          ) : (
            <Button
              disabled={busy || !ready || (!choice.cpu && !choice.gpu)}
              onClick={() => run(() => start(choice))}
            >
              Start mining
            </Button>
          )}
          {status.node === "running" && !pooled && (
            <span className="text-xs text-slate">
              Block {group(status.height)} · {status.peers} {status.peers === 1 ? "peer" : "peers"}
            </span>
          )}
        </div>
      </Card>

      <section className="space-y-3">
        <h2 className="font-display text-lg font-bold">How to mine</h2>
        <Card className="divide-y divide-line text-sm">
          <label className="flex cursor-pointer gap-3 p-6">
            <input
              type="radio"
              name="how"
              className="mt-1 shrink-0 self-start accent-verdigris"
              checked={!choice.pooled}
              disabled={busy || status.mining}
              onChange={() => setChoice({ ...choice, pooled: false })}
            />
            <span>
              <span className="font-semibold text-ink">Alone</span>
              <span className="mt-1 block text-slate">
                A block you find is all yours. On an ordinary computer that can be a long wait, with nothing in between.
              </span>
            </span>
          </label>
          <div className="space-y-3 p-6">
            <label className="flex cursor-pointer gap-3">
              <input
                type="radio"
                name="how"
                className="mt-1 shrink-0 self-start accent-verdigris"
                checked={choice.pooled}
                disabled={busy || status.mining}
                onChange={() => setChoice({ ...choice, pooled: true })}
              />
              <span>
                <span className="font-semibold text-ink">With a pool</span>
                <span className="mt-1 block text-slate">
                  Many miners work together and share each block the pool finds, by the work each did: smaller
                  amounts, far more often. The pool keeps a fee and decides when it pays. Needs no built-in node.
                </span>
              </span>
            </label>
            {choice.pooled && (
              <div className="space-y-2 pl-7">
                <label className="block text-slate">
                  The pool's address
                  <input
                    value={choice.pool}
                    disabled={busy || status.mining}
                    onChange={(e) => setChoice({ ...choice, pool: e.target.value })}
                    placeholder="pool.example.com:8650"
                    spellCheck={false}
                    autoCapitalize="off"
                    autoCorrect="off"
                    className="mt-1.5 block w-full rounded-lg border border-line bg-card px-3 py-2 font-mono text-sm text-ink placeholder:text-slate/60 disabled:opacity-60"
                  />
                </label>
                {choice.pool.trim() !== "" && !poolAddress(choice.pool) && (
                  <p className="text-amber">A pool's address is a name and a port, like pool.example.com:8650.</p>
                )}
                <p className="text-xs text-slate">
                  Pools are run by other people, not by this wallet. A pool learns your address and your computer's
                  internet address, and you rely on it to pay what it owes. Choose one you trust.
                </p>
              </div>
            )}
            {status.mining && <p className="pl-7 text-xs text-slate">Stop mining to change this.</p>}
          </div>
        </Card>
      </section>

      <section className="space-y-3">
        <h2 className="font-display text-lg font-bold">Mine with</h2>
        <Card className="divide-y divide-line text-sm">
          <div className="space-y-3 p-6">
            <Switch
              label="Processor"
              on={choice.cpu}
              disabled={busy}
              onChange={(cpu) => change({ ...choice, cpu })}
              note={working && status.cpu ? rate(status.cpu_rate) : undefined}
            />
            <p className="text-slate">Works on every computer. Slower than a graphics card, and gentler.</p>
            {status.cores > 1 && (
              <label className="flex flex-wrap items-center gap-2 text-slate">
                Use
                <select
                  value={choice.threads}
                  disabled={busy || !choice.cpu}
                  onChange={(e) => change({ ...choice, threads: Number(e.target.value) })}
                  className="rounded-lg border border-line bg-card px-2 py-1.5 text-ink disabled:opacity-50"
                >
                  {Array.from({ length: status.cores }, (_, i) => i + 1).map((n) => (
                    <option key={n} value={n}>
                      {n}
                    </option>
                  ))}
                </select>
                of this computer's {status.cores} processor threads. Fewer keeps it responsive for other work.
              </label>
            )}
          </div>
          <div className="space-y-3 p-6">
            <Switch
              label="Graphics card"
              on={choice.gpu}
              disabled={busy}
              onChange={(gpu) => change({ ...choice, gpu })}
              note={working && status.gpu && !status.gpu_problem ? (status.gpu_name ? rate(status.gpu_rate) : "Starting…") : undefined}
            />
            <p className="text-slate">
              Many times faster where the graphics card is a capable one. The computer will run hot, its fans loud,
              and a laptop's battery will drain quickly. Leave this off if you would rather it did not.
            </p>
            {status.gpu_name && status.mining && <p className="text-xs text-slate">Using {status.gpu_name}</p>}
            {status.gpu_problem && status.mining && (
              <Alert tone="caution">
                The graphics card cannot be used: {status.gpu_problem}
                {status.cpu ? " Mining continues on the processor." : " Turn on the processor to mine without it."}
              </Alert>
            )}
          </div>
        </Card>
      </section>

      <Card className="space-y-2 p-6 text-sm text-slate">
        <p>
          Mining is a lottery among everyone mining: each block goes to whoever finds it first, and pays its finder
          newly issued {TICKER}. A faster computer gets more tickets, never a guarantee.
        </p>
        {pooled ? (
          <p>
            With a pool, the pool finds the blocks and pays this wallet its part afterwards, by the pool's own rules.
            Payments appear on the Balance screen when the pool sends them. Mining keeps going while the wallet is
            locked, and stops when you close it.
          </p>
        ) : (
          <p>
            Rewards are paid to this wallet and appear on the Balance screen, first as coins that cannot be spent yet.
            Mining keeps going while the wallet is locked, and stops when you close it.
          </p>
        )}
        {overview?.connected && overview.network_test && (
          <p className="text-amber">This is the {overview.network.toLowerCase()}: its coins have no value.</p>
        )}
        {status.address && (
          <p>
            Paying <span className="selectable font-mono text-xs text-ink">{shorten(status.address, 14, 10)}</span>
          </p>
        )}
      </Card>
    </div>
  );
}

/** True while a pool session is running. */
function isPooled(status: MiningStatus): boolean {
  return status.mining && status.pool !== "";
}

function headline(status: MiningStatus): string {
  if (isPooled(status)) {
    if (status.phase === "peers") return "Reaching the pool…";
    if (status.phase === "idle") return "Nothing to mine with";
    return status.pool_name ? `Mining for ${status.pool_name}` : "Mining for a pool";
  }
  if (status.node === "starting") return "The built-in node is starting…";
  if (status.node !== "running") return "Not mining";
  if (!status.mining) return status.behind ? "Not mining · catching up with the network" : "Not mining";
  switch (status.phase) {
    case "peers":
      return "Looking for other nodes…";
    case "sync":
      return "Catching up with the network…";
    case "mining":
      return "Mining";
    default:
      return "Nothing to mine with";
  }
}

function detail(status: MiningStatus): string {
  if (!status.mining) return "Choose how to mine and what with below, then start.";
  if (isPooled(status)) {
    if (status.phase === "peers") return `Asking ${status.pool} for work. This needs an internet connection.`;
    if (status.phase === "idle") return "The graphics card could not be used and the processor is switched off.";
    const shares = status.shares === 1 ? "1 share" : `${group(status.shares)} shares`;
    const fee = status.pool_fee_percent !== null ? ` The pool keeps ${status.pool_fee_percent}% of each block it finds.` : "";
    const found = status.pool_found > 0 ? ` This computer has found ${status.pool_found === 1 ? "1 block" : `${group(status.pool_found)} blocks`} for the pool.` : "";
    return `${shares} accepted since you started: a share is proof of work done, and your part of the pool's blocks follows from them.${fee}${found}`;
  }
  switch (status.phase) {
    case "peers":
      return "Mining starts once this wallet is connected to the network. This needs an internet connection.";
    case "sync":
      return `Downloading the chain: at block ${group(status.height)}. Mining starts by itself when this is done.`;
    case "mining": {
      const found = status.gpu_found > 0 ? ` The graphics card has found ${status.gpu_found === 1 ? "1 block" : `${group(status.gpu_found)} blocks`} since you started.` : "";
      if (status.block_secs === null) return `Measuring speed…${found}`;
      return `At this speed, a block about every ${about(status.block_secs)} on average. Luck decides: it can take far longer, or less.${found}`;
    }
    default:
      return "The graphics card could not be used and the processor is switched off.";
  }
}

/** Shown on the lock screen: mining outlives the lock, so say so and offer to stop it. */
export function MiningNote() {
  const [status, refresh] = useMining(4000);
  if (!status?.mining) return null;
  return (
    <div className="fixed inset-x-0 bottom-0 border-t border-line bg-card">
      <div className="mx-auto flex w-full max-w-4xl flex-wrap items-center gap-x-4 gap-y-1 px-6 py-2 text-sm">
        <span className="flex items-center gap-1.5">
          <i className="h-2 w-2 rounded-full bg-verdigris" />
          {status.phase === "mining" ? `Mining · ${rate(status.cpu_rate + status.gpu_rate)}` : "Mining is waiting for the network"}
        </span>
        <span className="flex-1 text-slate">It continues while the wallet is locked.</span>
        <Button variant="quiet" className="px-3 py-1.5" onClick={() => api.stopMining().catch(() => {}).then(refresh)}>
          Stop mining
        </Button>
      </div>
    </div>
  );
}

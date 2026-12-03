import type { BlockSummary } from "@/lib/api";
import { duration, group } from "@/lib/format";

/**
 * When recent blocks arrived. Proof of work finds blocks at random moments
 * that only average out to the target spacing; this draws each block at the
 * moment it was found, against a ruler marked in target intervals.
 */
export function Arrivals({ blocks, now, target }: { blocks: BlockSummary[]; now: number; target: number }) {
  if (blocks.length < 2) return null;
  const oldest = blocks[blocks.length - 1].timestamp;
  const span = Math.max(now - oldest, target);
  const width = 1000;
  const x = (t: number) => ((t - oldest) / span) * width;
  const elapsed = blocks[0].timestamp - oldest;
  const average = elapsed / (blocks.length - 1);
  // Keep the ruler readable: at most ~60 marks.
  const step = target * Math.max(1, Math.ceil(span / target / 60));
  const marks = Array.from({ length: Math.floor(span / step) + 1 }, (_, i) => oldest + i * step);
  const summary = `The last ${blocks.length} blocks arrived over ${duration(elapsed)}, one every ${average.toFixed(1)} seconds on average. The target is ${target} seconds.`;

  return (
    <figure className="rounded-lg border border-line bg-card p-4 sm:p-5">
      <figcaption className="mb-3 flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1">
        <span className="font-display text-lg font-bold">Block arrivals</span>
        <span className="text-sm text-slate">
          one every <strong className="text-ink">{average.toFixed(1)} s</strong> on average · target {target} s
        </span>
      </figcaption>
      <svg viewBox={`0 0 ${width} 76`} preserveAspectRatio="none" className="h-20 w-full" role="img" aria-label={summary}>
        {marks.map((t) => (
          <line key={t} x1={x(t)} x2={x(t)} y1={62} y2={70} stroke="var(--line)" strokeWidth={1} vectorEffect="non-scaling-stroke" />
        ))}
        <line x1={0} x2={width} y1={62} y2={62} stroke="var(--line)" strokeWidth={1} vectorEffect="non-scaling-stroke" />
        {blocks.map((block) => (
          <line
            key={block.hash}
            className="arrive"
            style={{ transformOrigin: "0 62px" }}
            x1={x(block.timestamp)}
            x2={x(block.timestamp)}
            y1={block.transactions > 0 ? 4 : 22}
            y2={62}
            stroke={block.transactions > 0 ? "var(--amber)" : "var(--verdigris)"}
            strokeWidth={block.transactions > 0 ? 3 : 2}
            strokeOpacity={block.transactions > 0 ? 1 : 0.75}
            vectorEffect="non-scaling-stroke"
          >
            <title>{`Block ${group(block.height)}, ${block.transactions} transactions`}</title>
          </line>
        ))}
      </svg>
      <div className="mt-1 flex flex-wrap justify-between gap-x-6 text-xs text-slate">
        <span>{duration(span)} ago</span>
        <span className="flex gap-4">
          <span>
            <i className="mr-1.5 inline-block h-2.5 w-0.5 bg-verdigris align-middle" />
            empty block
          </span>
          <span>
            <i className="mr-1.5 inline-block h-3.5 w-[3px] bg-amber align-middle" />
            block with transactions
          </span>
          <span>
            <i className="mr-1.5 inline-block h-1.5 w-px bg-slate align-middle" />
            {step === target ? `${target} s ruler` : `${duration(step)} ruler`}
          </span>
        </span>
        <span>now</span>
      </div>
    </figure>
  );
}

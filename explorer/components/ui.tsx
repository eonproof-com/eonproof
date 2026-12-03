import Link from "next/link";
import type { ReactNode } from "react";
import { scheme, shorten } from "@/lib/format";

/** A block hash, with the leading zeros that prove the work dimmed. */
export function WorkHash({ hash, short = false }: { hash: string; short?: boolean }) {
  const zeros = hash.match(/^0*/)?.[0].length ?? 0;
  const rest = hash.slice(zeros);
  return (
    <span className="font-mono text-xs break-all" title={short ? hash : undefined}>
      <span className="text-slate/60">{hash.slice(0, zeros)}</span>
      {short ? shorten(rest, 8, 8) : rest}
    </span>
  );
}

export function AddressLink({ address, short = false }: { address: string; short?: boolean }) {
  return (
    <Link href={`/address/${address}`} title={address} className="font-mono text-xs break-all text-verdigris hover:underline">
      {short ? shorten(address) : address}
    </Link>
  );
}

export function TxLink({ id, short = false }: { id: string; short?: boolean }) {
  return (
    <Link href={`/tx/${id}`} title={id} className="font-mono text-xs break-all text-verdigris hover:underline">
      {short ? shorten(id) : id}
    </Link>
  );
}

const PART = {
  classical: { name: "elliptic curve", colour: "bg-amber" },
  lattice: { name: "lattice", colour: "bg-verdigris" },
  hash: { name: "hash-based", colour: "bg-violet" },
} as const;

/** A signature scheme, with one bar per kind of mathematics it relies on. */
export function SchemeBadge({ name }: { name: string }) {
  const { label, parts } = scheme(name);
  return (
    <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-1">
      <span className="flex h-4 overflow-hidden rounded-sm" aria-hidden>
        {parts.map((part) => (
          <span key={part} className={`w-2 ${PART[part].colour}`} />
        ))}
      </span>
      <span className="font-medium">{label}</span>
      {parts.length > 0 && <span className="text-sm text-slate">{parts.map((part) => PART[part].name).join(" + ")}</span>}
    </span>
  );
}

export function PageTitle({ kind, children }: { kind: string; children: ReactNode }) {
  return (
    <div className="mb-6">
      <p className="text-sm text-slate">{kind}</p>
      <h1 className="font-display text-3xl font-bold tracking-tight sm:text-4xl">{children}</h1>
    </div>
  );
}

export function Facts({ children }: { children: ReactNode }) {
  return <dl className="divide-y divide-line rounded-lg border border-line bg-card">{children}</dl>;
}

export function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid gap-1 px-4 py-3 sm:grid-cols-[11rem_1fr] sm:gap-4">
      <dt className="text-sm text-slate">{label}</dt>
      <dd className="min-w-0">{children}</dd>
    </div>
  );
}

export function Notice({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="mx-auto max-w-xl py-16 text-center">
      <h1 className="font-display text-3xl font-bold tracking-tight">{title}</h1>
      <div className="mt-3 text-slate">{children}</div>
      <Link href="/" className="mt-6 inline-block font-semibold text-verdigris hover:underline">
        Go to the latest blocks
      </Link>
    </div>
  );
}

export function Pager({ children }: { children: ReactNode }) {
  return <nav className="mt-4 flex gap-6 text-sm font-semibold text-verdigris">{children}</nav>;
}

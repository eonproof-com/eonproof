import { useState, type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode } from "react";
import { chunks, copyText, scheme } from "./api";

export function Button({
  variant = "primary",
  className = "",
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: "primary" | "quiet" | "danger" }) {
  const styles = {
    primary: "bg-verdigris text-card hover:opacity-90",
    quiet: "border border-line bg-card text-ink hover:border-slate",
    danger: "border border-danger text-danger hover:bg-danger hover:text-card",
  }[variant];
  return (
    <button
      {...props}
      className={`rounded-lg px-4 py-2.5 text-sm font-semibold transition disabled:cursor-not-allowed disabled:opacity-50 ${styles} ${className}`}
    />
  );
}

export function Field({
  label,
  hint,
  error,
  mono = false,
  ...props
}: InputHTMLAttributes<HTMLInputElement> & { label: string; hint?: ReactNode; error?: string | null; mono?: boolean }) {
  return (
    <label className="block">
      <span className="mb-1.5 block text-sm font-medium">{label}</span>
      <input
        {...props}
        autoComplete="off"
        autoCorrect="off"
        autoCapitalize="off"
        spellCheck={false}
        className={`selectable w-full rounded-lg border bg-card px-3 py-2.5 ${mono ? "font-mono text-xs" : ""} ${
          error ? "border-danger" : "border-line"
        }`}
      />
      {error ? (
        <span className="mt-1.5 block text-sm text-danger">{error}</span>
      ) : (
        hint && <span className="mt-1.5 block text-sm text-slate">{hint}</span>
      )}
    </label>
  );
}

/** An on/off control with its label, and optionally a reading shown beside it. */
export function Switch({
  label,
  on,
  onChange,
  disabled = false,
  note,
}: {
  label: string;
  on: boolean;
  onChange: (on: boolean) => void;
  disabled?: boolean;
  note?: string;
}) {
  return (
    <div className="flex items-center gap-3">
      <button
        type="button"
        role="switch"
        aria-checked={on}
        aria-label={label}
        disabled={disabled}
        onClick={() => onChange(!on)}
        className={`relative h-6 w-11 shrink-0 rounded-full transition disabled:cursor-not-allowed disabled:opacity-50 ${on ? "bg-verdigris" : "bg-line"}`}
      >
        <i className={`absolute top-0.5 left-0.5 h-5 w-5 rounded-full bg-card shadow transition-transform ${on ? "translate-x-5" : ""}`} />
      </button>
      <span className="flex-1 text-base font-semibold text-ink">{label}</span>
      <span className="text-sm tabular-nums text-slate">{note ?? (on ? "On" : "Off")}</span>
    </div>
  );
}

export function Card({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <section className={`rounded-xl border border-line bg-card ${className}`}>{children}</section>;
}

export function Alert({ tone = "danger", children }: { tone?: "danger" | "caution" | "ok"; children: ReactNode }) {
  const styles = {
    danger: "border-danger text-danger",
    caution: "border-amber text-amber",
    ok: "border-verdigris text-verdigris",
  }[tone];
  return (
    <div role={tone === "danger" ? "alert" : "status"} className={`rounded-lg border bg-card px-4 py-3 text-sm ${styles}`}>
      {children}
    </div>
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

/** An address set in groups of four, so it can be checked against another copy by eye. */
export function AddressBlock({ address, size = "text-sm" }: { address: string; size?: string }) {
  return (
    <span className={`selectable flex flex-wrap gap-x-2 gap-y-1 font-mono ${size}`} aria-label={address}>
      {chunks(address).map((part, i) => (
        <span key={i} className={i === 0 || i >= chunks(address).length - 2 ? "text-verdigris" : undefined}>
          {part}
        </span>
      ))}
    </span>
  );
}

export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  return (
    <Button
      variant="quiet"
      onClick={async () => {
        setState((await copyText(text)) ? "copied" : "failed");
        setTimeout(() => setState("idle"), 2000);
      }}
    >
      {state === "copied" ? "Copied" : state === "failed" ? "Select and copy it by hand" : label}
    </Button>
  );
}

/** The Eonproof mark: an "e" drawn in one stroke, with a dot in its opening. */
export function Mark({ size = 28 }: { size?: number }) {
  return (
    <svg viewBox="100 100 824 824" width={size} height={size} aria-hidden className="shrink-0 self-center">
      <rect x="100" y="100" width="824" height="824" rx="184" fill="#1b1f3b" />
      <path
        d="M322 512 H702 A190 190 0 1 0 634.1 657.5"
        fill="none"
        stroke="#5fcfbd"
        strokeWidth="64"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <circle cx="684" cy="593" r="22" fill="#f0b54a" />
    </svg>
  );
}

/** The mark and the name. `bar` is for the bar at the top of an open wallet, where room is short:
 *  the word "wallet" is left out, and in a narrow window the name too, so that the tabs and Lock fit. */
export function Wordmark({ bar = false }: { bar?: boolean }) {
  return (
    <span className="flex shrink-0 items-baseline gap-2">
      <Mark />
      <span className={`font-display text-2xl font-extrabold tracking-tight ${bar ? "hidden min-[900px]:inline" : ""}`}>Eonproof</span>
      {!bar && <span className="hidden text-sm text-slate min-[800px]:inline">wallet</span>}
    </span>
  );
}

import type { Metadata } from "next";
import { Bricolage_Grotesque, Instrument_Sans, Martian_Mono } from "next/font/google";
import Link from "next/link";
import { faucetEnabled } from "@/lib/faucet";
import "./globals.css";

const display = Bricolage_Grotesque({ variable: "--font-display", subsets: ["latin"] });
const body = Instrument_Sans({ variable: "--font-body", subsets: ["latin"] });
const data = Martian_Mono({ variable: "--font-data", subsets: ["latin"] });

export const metadata: Metadata = {
  title: { default: "Eonproof explorer", template: "%s · Eonproof explorer" },
  description: "Blocks, transactions and addresses on the Eonproof post-quantum blockchain.",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en" className={`${display.variable} ${body.variable} ${data.variable} h-full antialiased`}>
      <body className="flex min-h-full flex-col font-sans text-[15px] leading-relaxed">
        <header className="border-b border-line bg-card">
          <div className="mx-auto flex w-full max-w-6xl flex-wrap items-center gap-x-8 gap-y-3 px-4 py-4">
            <Link href="/" className="flex items-baseline gap-2">
              <svg viewBox="100 100 824 824" width="28" height="28" aria-hidden className="shrink-0 self-center">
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
              <span className="font-display text-2xl font-extrabold tracking-tight">Eonproof</span>
              <span className="text-sm text-slate">explorer</span>
            </Link>
            <form action="/search" method="get" role="search" className="flex min-w-0 flex-1 basis-72 gap-2">
              <input
                name="q"
                type="search"
                required
                autoComplete="off"
                spellCheck={false}
                aria-label="Search by height, block hash, transaction id, address or name"
                placeholder="Height, block hash, transaction id, address or name"
                className="min-w-0 flex-1 rounded-md border border-line bg-fog px-3 py-2 font-mono text-xs placeholder:font-sans placeholder:text-sm placeholder:text-slate"
              />
              <button type="submit" className="rounded-md bg-ink px-4 py-2 text-sm font-semibold text-fog">
                Search
              </button>
            </form>
            <Link href="/pending" className="text-sm font-semibold text-verdigris hover:underline">
              Waiting
            </Link>
            <Link href="/network" className="text-sm font-semibold text-verdigris hover:underline">
              Network
            </Link>
            <Link href="/stamp" className="text-sm font-semibold text-verdigris hover:underline">
              Timestamps
            </Link>
            <Link href="/verify" className="text-sm font-semibold text-verdigris hover:underline">
              Messages
            </Link>
            {faucetEnabled && (
              <Link href="/faucet" className="text-sm font-semibold text-verdigris hover:underline">
                Faucet
              </Link>
            )}
          </div>
        </header>
        <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-8">{children}</main>
        <footer className="mx-auto w-full max-w-6xl px-4 pb-8 text-sm text-slate">
          Signatures are ML-DSA and SLH-DSA; hashing and mining use SHA3-256. This explorer only reads the chain.
        </footer>
      </body>
    </html>
  );
}

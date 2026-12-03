import type { Metadata } from "next";
import { Bricolage_Grotesque, Instrument_Sans, Martian_Mono } from "next/font/google";
import Link from "next/link";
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
                aria-label="Search by height, block hash, transaction id or address"
                placeholder="Height, block hash, transaction id or address"
                className="min-w-0 flex-1 rounded-md border border-line bg-fog px-3 py-2 font-mono text-xs placeholder:font-sans placeholder:text-sm placeholder:text-slate"
              />
              <button type="submit" className="rounded-md bg-ink px-4 py-2 text-sm font-semibold text-fog">
                Search
              </button>
            </form>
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

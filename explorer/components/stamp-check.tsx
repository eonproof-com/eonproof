"use client";

import Link from "next/link";
import { useRef, useState } from "react";

type Stamp = { id: string; by: string; block_height: number; timestamp: number; confirmations: number };
type Found =
  | { state: "idle" }
  | { state: "working"; name: string }
  | { state: "stamped"; name: string; fingerprint: string; stamps: Stamp[] }
  | { state: "none"; name: string; fingerprint: string }
  | { state: "problem"; text: string };

function when(timestamp: number): string {
  return new Date(timestamp * 1000).toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

/** Works out a file's fingerprint in the browser and asks whether the chain holds it. The file is never uploaded. */
export function StampCheck() {
  const [found, setFound] = useState<Found>({ state: "idle" });
  const [over, setOver] = useState(false);
  const input = useRef<HTMLInputElement>(null);

  async function check(file: File) {
    setFound({ state: "working", name: file.name });
    try {
      const digest = await crypto.subtle.digest("SHA-256", await file.arrayBuffer());
      const fingerprint = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
      const response = await fetch(`/api/stamp/${fingerprint}`, { cache: "no-store" });
      if (response.status === 404) return setFound({ state: "none", name: file.name, fingerprint });
      if (!response.ok) return setFound({ state: "problem", text: response.status === 429 ? "Too many checks from here just now. Try again in a minute." : "The explorer could not look this up just now. Try again shortly." });
      const body = (await response.json()) as { stamps: Stamp[] };
      setFound({ state: "stamped", name: file.name, fingerprint, stamps: body.stamps });
    } catch {
      setFound({ state: "problem", text: "This file could not be read, or the explorer could not be reached." });
    }
  }

  return (
    <div className="max-w-2xl">
      <button
        type="button"
        onClick={() => input.current?.click()}
        onDragOver={(e) => {
          e.preventDefault();
          setOver(true);
        }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => {
          e.preventDefault();
          setOver(false);
          const file = e.dataTransfer.files[0];
          if (file) check(file);
        }}
        className={`w-full rounded-lg border border-dashed px-6 py-10 text-center ${over ? "border-verdigris bg-card" : "border-line"}`}
      >
        <span className="block font-semibold">Choose a file, or drop one here</span>
        <span className="mt-1 block text-sm text-slate">It stays on your computer. Only its fingerprint is looked up.</span>
      </button>
      <input
        ref={input}
        type="file"
        className="hidden"
        onChange={(e) => {
          const file = e.target.files?.[0];
          if (file) check(file);
          e.target.value = "";
        }}
      />

      <div className="mt-6" aria-live="polite">
        {found.state === "working" && <p className="text-slate">Working out the fingerprint of {found.name}…</p>}
        {found.state === "problem" && <p className="rounded-lg border border-amber bg-card px-4 py-3">{found.text}</p>}
        {found.state === "none" && (
          <div className="rounded-lg border border-line bg-card px-5 py-4">
            <p className="font-semibold">Not stamped</p>
            <p className="mt-1 text-slate">
              No confirmed payment on this network stamps <span className="break-all text-ink">{found.name}</span> exactly as it is now. If it was
              stamped and then edited, even by one character, it no longer matches.
            </p>
            <Fingerprint value={found.fingerprint} />
            <HowToStamp fingerprint={found.fingerprint} />
          </div>
        )}
        {found.state === "stamped" && (
          <div className="rounded-lg border border-verdigris bg-card px-5 py-4">
            <p className="font-semibold text-verdigris">Stamped</p>
            <p className="mt-1">
              <span className="break-all">{found.name}</span> existed, exactly as it is now, by{" "}
              <span className="font-semibold">{when(found.stamps[0].timestamp)}</span>.
            </p>
            <ul className="mt-4 space-y-3">
              {found.stamps.map((stamp, i) => (
                <li key={stamp.id} className="text-sm">
                  <span className="text-slate">{i === 0 ? "First stamped" : "Also stamped"} in block </span>
                  <Link href={`/block/${stamp.block_height}`} className="font-semibold text-verdigris hover:underline">
                    {stamp.block_height.toLocaleString("en-US")}
                  </Link>
                  <span className="text-slate">
                    , {when(stamp.timestamp)}, {stamp.confirmations.toLocaleString("en-US")} confirmations, by{" "}
                  </span>
                  <Link href={`/address/${stamp.by}`} className="font-mono break-all text-verdigris hover:underline">
                    {stamp.by}
                  </Link>
                  <span className="text-slate"> · </span>
                  <Link href={`/tx/${stamp.id}`} className="text-verdigris hover:underline">
                    the payment
                  </Link>
                </li>
              ))}
            </ul>
            <Fingerprint value={found.fingerprint} />
          </div>
        )}
      </div>
    </div>
  );
}

/** What to do to stamp the file just checked: the memo to pay with, ready to copy. */
function HowToStamp({ fingerprint }: { fingerprint: string }) {
  const memo = `stamp:${fingerprint}`;
  const [copied, setCopied] = useState(false);
  return (
    <div className="mt-5 border-t border-line pt-4">
      <p className="font-semibold">Stamp it now</p>
      <ol className="mt-2 list-decimal space-y-1 pl-5 text-sm text-slate">
        <li>Open your Eonproof wallet and go to Send.</li>
        <li>Pay your own address the smallest amount (0.00000001). Only the network fee is spent.</li>
        <li>Paste this as the memo, exactly:</li>
      </ol>
      <div className="mt-3 flex flex-wrap items-start gap-3">
        <code className="selectable min-w-0 flex-1 rounded-lg border border-line bg-fog px-3 py-2 font-mono text-sm break-all text-ink">{memo}</code>
        <button
          type="button"
          onClick={() => navigator.clipboard.writeText(memo).then(() => setCopied(true), () => setCopied(false))}
          className="rounded-lg border border-line px-3 py-2 text-sm font-semibold text-verdigris hover:border-verdigris"
        >
          {copied ? "Copied" : "Copy memo"}
        </button>
      </div>
      <p className="mt-3 text-sm text-slate">
        Once a block takes the payment, choose the file here again and it shows as stamped by your address. Keep the file
        exactly as it is.
      </p>
    </div>
  );
}

function Fingerprint({ value }: { value: string }) {
  return (
    <p className="mt-4 text-sm text-slate">
      Fingerprint (SHA-256): <span className="selectable font-mono break-all text-ink">{value}</span>
    </p>
  );
}

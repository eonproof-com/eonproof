"use client";

import Link from "next/link";
import { useState, type FormEvent } from "react";

type Check = { good: boolean; verdict: string; summary: string; address: string; message: string; scheme: string; names: { name: string }[] };
type Found = { state: "idle" } | { state: "working" } | { state: "checked"; check: Check } | { state: "problem"; text: string };

/** Sends a pasted signed message to be checked and shows what it proves. */
export function MessageCheck() {
  const [text, setText] = useState("");
  const [found, setFound] = useState<Found>({ state: "idle" });

  async function check(e: FormEvent) {
    e.preventDefault();
    setFound({ state: "working" });
    try {
      const response = await fetch("/api/verify-message", { method: "POST", body: text, cache: "no-store" });
      const body = await response.json();
      if (!response.ok) return setFound({ state: "problem", text: typeof body.error === "string" ? body.error : "This could not be checked just now. Try again shortly." });
      setFound({ state: "checked", check: body as Check });
    } catch {
      setFound({ state: "problem", text: "The explorer could not be reached." });
    }
  }

  return (
    <div className="max-w-2xl">
      <form onSubmit={check}>
        <label className="block">
          <span className="mb-1.5 block text-sm font-semibold">Signed message</span>
          <textarea
            value={text}
            onChange={(e) => setText(e.target.value)}
            rows={7}
            required
            spellCheck={false}
            autoComplete="off"
            placeholder={'{ "format": "eonproof-signed-message-1", … }'}
            className="selectable w-full rounded-lg border border-line bg-card px-3 py-2.5 font-mono text-xs break-all placeholder:text-slate"
          />
        </label>
        <button type="submit" disabled={found.state === "working" || !text.trim()} className="mt-3 rounded-md bg-ink px-4 py-2 text-sm font-semibold text-fog disabled:opacity-50">
          {found.state === "working" ? "Checking…" : "Check it"}
        </button>
      </form>

      <div className="mt-6" aria-live="polite">
        {found.state === "problem" && <p className="rounded-lg border border-amber bg-card px-4 py-3">{found.text}</p>}
        {found.state === "checked" && (
          <div className={`rounded-lg border bg-card px-5 py-4 ${found.check.good ? "border-verdigris" : "border-amber"}`}>
            <p className={`font-semibold ${found.check.good ? "text-verdigris" : "text-amber"}`}>{found.check.good ? "Good signature" : "Does not show control"}</p>
            <p className="mt-1">{found.check.summary}</p>
            <dl className="mt-4 space-y-3 text-sm">
              <div>
                <dt className="text-slate">Message</dt>
                <dd className="selectable mt-0.5 rounded-md border border-line bg-fog px-3 py-2 whitespace-pre-wrap break-words">{found.check.message}</dd>
              </div>
              <div>
                <dt className="text-slate">{found.check.good ? "Signed by" : "Claims to speak for"}</dt>
                <dd>
                  <Link href={`/address/${found.check.address}`} className="font-mono break-all text-verdigris hover:underline">
                    {found.check.address}
                  </Link>
                </dd>
              </div>
              {found.check.names.length > 0 && (
                <div>
                  <dt className="text-slate">{found.check.names.length === 1 ? "Name this address holds" : "Names this address holds"}</dt>
                  <dd className="font-semibold">{found.check.names.map((n) => n.name).join(", ")}</dd>
                </div>
              )}
              <div>
                <dt className="text-slate">Signature scheme</dt>
                <dd>{found.check.scheme}</dd>
              </div>
            </dl>
          </div>
        )}
      </div>
    </div>
  );
}

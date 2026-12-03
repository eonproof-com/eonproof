"use client";

export default function ErrorPage({ reset }: { error: Error; reset: () => void }) {
  return (
    <div className="mx-auto max-w-xl py-16 text-center">
      <h1 className="font-display text-3xl font-bold tracking-tight">The node did not answer</h1>
      <p className="mt-3 text-slate">
        The explorer reads from a node, and that node is not reachable right now. Nothing is wrong with the chain
        itself.
      </p>
      <button onClick={reset} className="mt-6 rounded-md bg-ink px-4 py-2 text-sm font-semibold text-fog">
        Try again
      </button>
    </div>
  );
}

import { useMemo } from "react";
import qrcode from "qrcode-generator";
import type { Session } from "../api";
import { AddressBlock, Card, CopyButton } from "../ui";

export function Receive({ session }: { session: Session }) {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl font-bold">Receive</h1>
        <p className="mt-1 text-slate">Give this address to whoever is paying you. It is safe to share and never changes.</p>
      </div>
      <Card className="flex flex-col gap-6 p-6 sm:flex-row sm:items-center">
        <div className="shrink-0 self-start">
          <AddressCode address={session.address} />
          <p className="mt-2 w-44 text-xs text-slate">A phone wallet can scan this instead of typing. It holds the address and nothing else.</p>
        </div>
        <div className="min-w-0">
          <AddressBlock address={session.address} size="text-base" />
          <div className="mt-5">
            <CopyButton text={session.address} label="Copy address" />
          </div>
        </div>
      </Card>
      <p className="text-sm text-slate">
        The last eight characters are a checksum, so a mistyped address is rejected instead of losing a payment. When
        you read it out or compare it, check the highlighted start and end groups first.
      </p>
    </div>
  );
}

/** The address as a code to scan: dark on white whatever the wallet's colours, with the clear border scanners need. */
function AddressCode({ address }: { address: string }) {
  const { size, path } = useMemo(() => {
    const code = qrcode(0, "M");
    code.addData(address);
    code.make();
    const count = code.getModuleCount();
    const edge = 4;
    let d = "";
    for (let row = 0; row < count; row++) {
      for (let col = 0; col < count; col++) {
        if (code.isDark(row, col)) d += `M${col + edge} ${row + edge}h1v1h-1z`;
      }
    }
    return { size: count + 2 * edge, path: d };
  }, [address]);
  return (
    <svg viewBox={`0 0 ${size} ${size}`} className="h-44 w-44 rounded-lg" role="img" aria-label="This address as a code to scan" shapeRendering="crispEdges">
      <rect width={size} height={size} fill="#ffffff" />
      <path d={path} fill="#101426" />
    </svg>
  );
}

import type { Session } from "../api";
import { AddressBlock, Card, CopyButton } from "../ui";

export function Receive({ session }: { session: Session }) {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl font-bold">Receive</h1>
        <p className="mt-1 text-slate">Give this address to whoever is paying you. It is safe to share and never changes.</p>
      </div>
      <Card className="p-6">
        <AddressBlock address={session.address} size="text-base" />
        <div className="mt-5">
          <CopyButton text={session.address} label="Copy address" />
        </div>
      </Card>
      <p className="text-sm text-slate">
        The last eight characters are a checksum, so a mistyped address is rejected instead of losing a payment. When
        you read it out or compare it, check the highlighted start and end groups first.
      </p>
    </div>
  );
}

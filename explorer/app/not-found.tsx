import { Notice } from "@/components/ui";

export default function NotFound() {
  return (
    <Notice title="Nothing here">
      <p>This node has no block, transaction or page at that address.</p>
    </Notice>
  );
}

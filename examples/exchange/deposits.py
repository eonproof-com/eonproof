#!/usr/bin/env python3
"""Watches one address for deposits, the way docs/INTEGRATION.md describes.

  deposits.py --address ADDRESS [--rpc 127.0.0.1:8645] [--confirmations 60]
              [--state deposits.json] [--from-height N] [--once]

Prints one line of JSON for each thing that happens:

  {"event": "seen",     "id": ..., "amount": units, "memo": ..., "height": ...}
  {"event": "credited", "id": ..., ...}   deep enough: credit the customer now
  {"event": "removed",  "id": ..., ...}   its block was replaced before it was credited
  {"event": "REVERSED", "id": ..., ...}   its block was replaced AFTER it was credited

Everything it knows is in the state file, written after every step, so it can
be stopped and started at any time. A line may be printed twice if it is
stopped at the wrong moment: act on each transaction id once.

The first run starts at the newest block (or --from-height) and sees only
what comes after. Needs nothing but Python 3 and a node's --rpc interface.
"""
import argparse, json, os, sys, time, urllib.error, urllib.request

KEEP = 1100  # blocks remembered, a little more than can ever be replaced


def get(rpc, path):
    """The node's answer, or None if it has nothing at that path. Raises if it cannot be reached."""
    try:
        with urllib.request.urlopen(f"http://{rpc}{path}", timeout=15) as reply:
            return json.load(reply)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


def say(event, deposit):
    print(json.dumps({"event": event, **deposit}), flush=True)


def save(path, state):
    with open(path + ".new", "w") as f:
        json.dump(state, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(path + ".new", path)


def step(rpc, address, confirmations, state):
    """Follows the chain as far as it goes now. Returns True if anything changed."""
    tip = get(rpc, "/status")["height"]
    changed = False
    while state["blocks"][-1][0] < tip:
        height, known = state["blocks"][-1]
        block = get(rpc, f"/block/{height + 1}")
        if block is None:  # the chain got shorter under us; look again next time
            break
        if block["prev_hash"] != known:
            # The block we built on is no longer part of the chain: forget it and what it held.
            if len(state["blocks"]) == 1:
                sys.exit("the chain was replaced further back than this script remembers; this needs a person")
            state["blocks"].pop()
            for id, deposit in list(state["deposits"].items()):
                if deposit["height"] == height:
                    say("REVERSED" if deposit["credited"] else "removed", deposit)
                    del state["deposits"][id]
            changed = True
            continue
        for tx in block["transactions"]:
            action = tx["action"]
            if action["type"] == "transfer" and action["to"] == address:
                deposit = {
                    "id": tx["id"], "height": block["height"], "block": block["hash"], "from": tx["from"],
                    "amount": action["amount"], "amount_coins": action["amount_coins"],
                    "memo": action.get("memo"), "memo_hex": action.get("memo_hex"), "credited": False,
                }
                state["deposits"][tx["id"]] = deposit
                say("seen", deposit)
        state["blocks"].append([block["height"], block["hash"]])
        del state["blocks"][:-KEEP]
        changed = True
    newest = state["blocks"][-1][0]
    for deposit in state["deposits"].values():
        if not deposit["credited"] and newest - deposit["height"] + 1 >= confirmations:
            deposit["credited"] = True
            say("credited", deposit)
            changed = True
    # Credited deposits too deep to be replaced need no more watching.
    for id in [id for id, d in state["deposits"].items() if d["credited"] and newest - d["height"] > KEEP]:
        del state["deposits"][id]
    return changed


def main():
    p = argparse.ArgumentParser(description="Watch an Eonproof address for deposits.")
    p.add_argument("--address", required=True)
    p.add_argument("--rpc", default="127.0.0.1:8645")
    p.add_argument("--confirmations", type=int, default=60)
    p.add_argument("--state", default="deposits.json")
    p.add_argument("--from-height", type=int)
    p.add_argument("--once", action="store_true", help="catch up with the chain and stop")
    a = p.parse_args()
    if os.path.exists(a.state):
        with open(a.state) as f:
            state = json.load(f)
        if state["address"] != a.address:
            sys.exit(f"{a.state} belongs to another address")
    else:
        start = a.from_height if a.from_height is not None else get(a.rpc, "/status")["height"]
        block = get(a.rpc, f"/block/{start}")
        if block is None:
            sys.exit(f"the node has no block {start}")
        state = {"address": a.address, "blocks": [[block["height"], block["hash"]]], "deposits": {}}
        save(a.state, state)
    while True:
        try:
            if step(a.rpc, a.address, a.confirmations, state):
                save(a.state, state)
        except (OSError, ValueError) as e:  # the node is away or busy: nothing is lost, try again
            print(f"waiting for the node: {e}", file=sys.stderr)
        if a.once:
            return
        time.sleep(5)


if __name__ == "__main__":
    main()

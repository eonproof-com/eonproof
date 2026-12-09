#!/usr/bin/env python3
"""Checks deposits.py against a pretend node whose chain is replaced part-way.

  python3 test_deposits.py

A real reorganisation is hard to arrange on purpose, so this one is staged:
blocks 3 to 5 are swapped for other blocks, taking one credited and one
uncredited deposit with them.
"""
import contextlib, io, json, threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import deposits

ME = "ep" + "11" * 36
chain = []


def block(height, prev, name, payments=()):
    txs = [{"id": id, "from": "ep" + "22" * 36, "action": {"type": "transfer", "to": to, "amount": amount, "amount_coins": str(amount / 1e8), "memo": memo, "memo_hex": memo.encode().hex()}} for id, to, amount, memo in payments]
    return {"height": height, "hash": name, "prev_hash": prev, "transactions": txs}


class Node(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/status":
            found = {"height": len(chain) - 1}
        else:
            n = int(self.path.rsplit("/", 1)[1])
            found = chain[n] if n < len(chain) else None
        self.send_response(200 if found else 404)
        self.end_headers()
        self.wfile.write(json.dumps(found or {"error": "no such block"}).encode())

    def log_message(self, *_):
        pass


def events(rpc, state, confirmations=2):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        deposits.step(rpc, ME, confirmations, state)
    return [(e["event"], e["id"]) for e in map(json.loads, out.getvalue().splitlines())]


server = HTTPServer(("127.0.0.1", 0), Node)
threading.Thread(target=server.serve_forever, daemon=True).start()
rpc = f"127.0.0.1:{server.server_port}"

chain[:] = [block(0, None, "g"), block(1, "g", "a1"), block(2, "a1", "a2")]
state = {"address": ME, "blocks": [[0, "g"]], "deposits": {}}
assert events(rpc, state) == []

chain += [block(3, "a2", "a3", [("d1", ME, 500, "tag-1"), ("other", "ep" + "33" * 36, 9, "")]), block(4, "a3", "a4")]
assert events(rpc, state) == [("seen", "d1"), ("credited", "d1")], "a deposit is seen, and credited at two confirmations"
chain += [block(5, "a4", "a5", [("d2", ME, 700, "tag-2")])]
assert events(rpc, state) == [("seen", "d2")], "one confirmation is not enough"
assert events(rpc, state) == [], "nothing is said twice"

# Blocks 3 to 5 are replaced by a longer branch that holds d2 but not d1.
chain[3:] = [block(3, "a2", "b3"), block(4, "b3", "b4", [("d2", ME, 700, "tag-2")]), block(5, "b4", "b5"), block(6, "b5", "b6")]
got = events(rpc, state)
assert got == [("removed", "d2"), ("REVERSED", "d1"), ("seen", "d2"), ("credited", "d2")], got
assert [b[1] for b in state["blocks"]] == ["g", "a1", "a2", "b3", "b4", "b5", "b6"]
assert list(state["deposits"]) == ["d2"]
print("ok: deposits are followed through a replaced chain")

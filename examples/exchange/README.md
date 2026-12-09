# A working deposit and withdrawal example

Two small programs that do what [docs/INTEGRATION.md](../../docs/INTEGRATION.md)
describes, to read, run and adapt. They need Python 3, the `eonproof`
program and a node you run yourself; nothing else is installed.

Experimental, open-source software. Use at your own risk, and try it on the
testnet first.

```
eonproof node --network testnet --rpc 127.0.0.1:8645 --explorer 127.0.0.1:8646
```

## Deposits

```
python3 deposits.py --address YOUR_DEPOSIT_ADDRESS --confirmations 60
```

Follows the chain block by block and prints a line of JSON when a payment
to the address is first seen, and another when it is deep enough to credit.
The customer's tag is in `memo`. It remembers where it was in
`deposits.json`, and it handles the chain being reorganised: a deposit whose
block is replaced is reported as `removed`, or as `REVERSED` if it had
already been credited, which with enough confirmations should never happen.

## Withdrawals

```
export EONPROOF_PASSWORD=...
python3 withdraw.py --ref order-881 --wallet hot.json --to ADDRESS --amount 12.5 --memo "withdrawal 881"
```

Run it again with the same `--ref` whenever you are unsure: after a crash,
a timeout, or just to ask. It answers `sent`, `confirmed` or `expired`, and
it never pays the same reference twice. A payment that did not get into a
block before its last valid block is made again, safely, because the first
can no longer be mined.

For larger balances keep the key off this machine and use `prepare`, `sign`
and `submit` by hand, or a shared account; see the integration guide.

## Tests

`python3 test_deposits.py` stages a reorganisation against a pretend node.
The withdrawal program needs `eonproof` 0.3.6 or later, which shows a
payment's id before it is sent.

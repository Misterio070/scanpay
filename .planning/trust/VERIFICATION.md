# Release evidence

Base revision fe941a4. Runtime and discovery used the existing merchant, the existing 20,000-unit USDC price and no outbound funds.

| Check | Evidence |
| --- | --- |
| Baseline | 253 tests passed before integration |
| x402 SDK | Version 2.31.0 accepted the synthetic quote, payment and receipt. Both Bazaar extension validators passed. |
| Integrated regression | 297 passed in Python 3.12 including 44 new cases. One Starlette test dependency deprecation warning. |
| Integer decisions | 343 price cases, 2,025 delivery cases and 1,365 admission cases compared against the test oracle |
| Negative and replay paths | Invalid terms, wrong chain, recipient and amount, expired authorization, lost response, concurrent claim, duplicate proof, restart, quota, off switch, agent budget |
| Native Rattle and AnTT | Open. No compiler present. The build host has less memory than the upstream bootstrap requires. |
| Settlement and income | Synthetic provider fixtures only. No live transaction test or external revenue claim. |

Release checks after publishing: compare the live health revision, public offer, status, REST validation and MCP discovery. Observe real buyer demand separately from tests. No wallet access required for these checks.

## Recovery and discovery milestone

Source baseline 8633feb. No tariff, recipient, buyer funding or scheduler change.
The 320-test suite included 23 recovery and discovery checks. Two separate
edge tests covered header isolation and an unavailable origin. One existing
public USDC receipt was also parsed through a read-only Base RPC call with
a synthetic time window. It was never sent to checkout or used to deliver
an order. No external sale or live paid round trip was established.

Run python rattle/trust/check_model.py with the isolated z3-solver 4.16.0.0
test dependency. No counterexample was found in the three exported integer
decision models over their declared domains. Native Rattle and AnTT remain
unverified. No model checker or research compiler runs in production.

Release checks must compare the deployed revision, manifest URLs, price metadata,
unpaid POST and MCP calls, status, recovery rejection, and unchanged recipient.
A working edge requires a separately verified Cloudflare deployment. Durable
server history requires a separately verified storage mount. To roll back,
disable the feature, preserve the SQLite ledger and revert the release.

# ScanPay delivery checks

## Objective
A purchasing agent submits up to ten redacted observations in one request. A seller can run the same check on outgoing jobs. One existing Base USDC tariff, no outbound funds, signup, new wallet, per-order human approval, customer code execution or seller reputation claims.

| Phase | Acceptance |
| --- | --- |
| 1. Decisions | Rattle sources, integer pricing and precedence, independent oracle, explicit proof status |
| 2. Fulfilment | Validate before payment. Detect stale, incomplete, unsafe-looking, duplicate and pending results. Return actions and a comparable cost per job. |
| 3. Billing | Base USDC only, existing recipient, 20,000 micro-USDC, verified exact settlement, immutable replay results, one uncertain payment never triggers a new settlement, 100 orders per UTC day |
| 4. Integration | HTTP and MCP share one ledger and policy. Machine-readable discovery, private local agent history, automation with no recurring server job. |
| 5. Release | Full regression, cold start, public metadata and negative checkout checks. Confirm deployment revision. Keep payout, personal data and synthetic checks out of sales. |

Track distinct external orders with confirmed settlement, fulfilment and costs separately. First commercial milestone is three independent buyers including one returning buyer in 14 days. No fabricated demand or self-purchases.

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

## Milestone 2 — recover paid work and publish discoverable prices

Keep the existing Base asset, recipient, tariff, UTC limit and kill switch. No wallet or scheduler changes.

1. Reconcile only a matching pending reservation with the original proof and a finalized USDC receipt. Fail closed with missing history. Never send the recovery request to a facilitator.
2. Make buyer retries and receipt caching durable across buyer restarts. Separate journal counters from external earnings. Publish a fail-closed storage check for hosts with a persistent mount.
3. Publish fixed prices in OpenAPI and canonical resource URLs. Let qualified buyers find the tool and its example without registration. Preserve the current canonical payment origin behind the legacy edge.
4. Run negative, replay, restart, public quote and regression checks. Verify the existing policy export over the bounded integer domains. Record separately which production dependencies are unverified.

# Quick Screen recovery experiment

The running service does not import this module. It has no payment or network
client. It retains only two integers for up to 24 hours of retrieval. Operators
would need to run the purge job to delete expired payloads. Do not advertise
report recovery to buyers.

Run the local checks with `python -m pytest -q tests/test_quick_recovery_stage.py`
from the repository root after installing the test requirements. SQLite covers
two competing writers and the application logic. A separate local PGlite test
exercised the SQL across a process restart and checked that a reused transfer
raised PostgreSQL error 23505. Neither environment proves production durability.

## Integration requirements

- Use a separate durable PostgreSQL database and a stable random server key.
  Changing this key changes the duplicate guard as well as access to old rows.
  Plan key rotation, backup restoration, retention and deletion before rollout.
- Generate a fresh random intent and a separate 32-byte recovery secret. Use a
  canonical digest covering the exact request, tier and terms. Never log these
  values. The server supplies the time. Commit the reservation before settlement.
  A duplicate intent must never trigger a second payment attempt.
- Accept confirmation only from an independent verifier that binds a finalized
  transfer to the right order, asset, amount, network, receiver and payer.
  Derive a stable digest from the chain and transfer identity independently of
  the order. Roll back on conflicts and reconcile uncertain payments.
- Before any launch, test multi-worker PostgreSQL transactions, outages between
  payment and confirmation, delivery of the complete agreed result, authenticated
  recovery, and redaction of requests, reports, credentials and receipts.

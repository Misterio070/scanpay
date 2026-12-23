# ScanPay D1 cutover rehearsal

This is an opt-in adapter for a small ledger. A separate D1 database and the empty
`scanpay_state` table are only preparation. Do not advertise durable hosting
until a host replacement and replay have been verified on the deployed service.

## What is covered

The API's payments, scan counters, session vouchers, Delivery Check reservations,
receipt metadata and admission epoch share one encrypted SQLite image. The same
operations serve HTTP and MCP. A write commits only when D1 updates its previous
revision and returns the new revision. Concurrent writers cannot overwrite each
other. A lost acknowledgement requires reconciliation. Ordinary logs, old
unavailable database generations and full scan result bodies are outside the
ledger. A saved transaction marker alone cannot reproduce a missing scan report.

Each operation fetches one image. Changes upload the new image. For the initial
low-volume release the raw image limit is 1,300,000 bytes, leaving space for
base64 and authenticated encryption under the D1 row limit. New POST requests
stop when fewer than 131,072 bytes remain. Monitor size and migrate before that
threshold. This design has synchronous remote I/O and uses Cloudflare API quota.
Load, latency, grant scope and remote failure behavior need a staging check.
The reserve is a safety margin and cannot guarantee admission under concurrent
growth. Use a single active writer. The legacy facilitator flow can still return
ambiguous results. Reconcile those manually before a new payment attempt.

## Local verification

Use a fresh checkout with no service credentials. Install the project's runtime
and test dependencies in an isolated environment. Use Python with SQLite
serialize and deserialize support.

```sh
python -B -m pytest -q tests/test_d1_journal.py
python -B -m pytest -q
```

The tests use a second local SQLite database as the D1 SQL fixture and mock the
REST transport. The replacement test starts two different Python processes,
removes the disposable local file, compares the original receipt bytes, replays
through HTTP and MCP, and rejects a changed order without contacting a facilitator.

## One-time access and migration

1. Confirm the D1 account and database. Use only an approved, narrowly scoped
   D1 write token. Avoid global API keys. A D1 write token can affect other D1
   resources within its grant. Review the scope before activation. If the
   available scope is too broad, use a dedicated Worker binding instead.
2. Set the following only in trusted secret storage and an isolated import
   environment. Keep an independent recoverable copy of the encryption key.
   Do not include values in code, chat, command arguments, logs or tickets.

   | Name | Value |
   |---|---|
   | SCANPAY_LEDGER_BACKEND | d1 |
   | SCANPAY_D1_ACCOUNT | Account ID |
   | SCANPAY_D1_DATABASE | Dedicated D1 UUID |
   | SCANPAY_D1_TOKEN | D1 API token |
   | SCANPAY_D1_KEY | Stable, independently random 32-byte key as 64 hex digits |

3. Rehearse with synthetic data in an isolated D1 database, never a customer
   database. Verify the HTTP API accepts the SQL and returns the expected
   revision. Verify no key appears in exceptions or logs. Keep payments disabled.
4. Pause all payment writers during the agreed cutover. Retain a consistent
   SQLite backup with committed WAL changes. Check every pending reservation,
   used marker, scan, active voucher and the database epoch. Public counters
   alone cannot establish completeness. Never initialize from an empty file
   when source history is missing or there could be outstanding claims.
5. Run the single-use operator command from the source checkout with a frozen,
   fully initialized source database. It cannot replace an existing row.

   ```sh
   python -B -m staging.import_journal /private/frozen.db --writers-paused
   ```

6. Start a single isolated service with the same configuration. Confirm health
   reports `ledger_backend=d1`. Compare epoch, stored counts and receipt checks
   after a cold start and a second instance replacement. Verify an unavailable
   journal cannot authorize checkout. Do not enable production writes unless
   the migration, rollback and capacity checks pass.

## Recovery

If activation fails before the first new write, keep both stores frozen and
verify that the source matches the imported revision before restoring the old
release. Once there are new writes, retain the D1-aware reader and recover
the latest verified state before rollback. Never revert to an empty local
file or automatically repeat settlement. An older D1 point-in-time restore
requires checking every intervening payment and reservation before reopening.
For key rotation freeze writes, verify a protected backup, re-encrypt into a
separate database and verify it before retiring any old key.

[Cloudflare D1 limits](https://developers.cloudflare.com/d1/platform/limits/) ·
[D1 API](https://developers.cloudflare.com/api/d1/methods/query/) ·
[Render Free storage behavior](https://render.com/docs/free)

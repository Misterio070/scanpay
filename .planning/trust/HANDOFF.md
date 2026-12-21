# ScanPay operating handoff

The 21 December 2026 API build adb657c passed 320 regressions. Production
answered HTTP and MCP with the same 20,000-unit Base quote. The legacy
Cloudflare origin was still targeting an unavailable tunnel. Worker fd0089ab
replaces the old forwarder c6a19888. Public GET health returned 200 with
the same revision, both quote paths returned 402, discovery returned three
resources and an empty legacy POST returned 409 without forwarding payment.
Roll back via Cloudflare deployment history if required. Never send a payment
to a stale origin. The supported API host is scanpay-ob3w.onrender.com.

The project command /scanpay-check is available in Antigravity when this
checkout is open. Its HTTP checks need only Python 3. Run the offline fixture
test in the same folder as check.py before editing the command. No schedule
or paid API key is set up. Local installation or execution on the owner's
machine must be verified separately.

Remaining open items include replacement-safe server storage, native Rattle
build and proof checks, buyer-authorized paid delivery, independent customer
acquisition and external revenue reconciliation. A successful availability
check cannot resolve these items. The new command uses no wallet.

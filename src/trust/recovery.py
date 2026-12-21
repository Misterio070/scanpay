"""Read-only recovery for an exact reserved order. No facilitator call or signing."""

import os
import re

import httpx

from ..discovery import BASE_USDC_CONTRACT, MERCHANT_EVM_WALLET
from .ledger import Stop

USED = "0x98de503528ee59b575ef0c0a2576a82497bfc029a5685b209e9ec333479b10a5"
TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
WAIT = "reconcile_do_not_resign"


def txid(value):
    if (
        not isinstance(value, str)
        or not re.fullmatch(r"0x[0-9a-fA-F]{64}", value)
        or not int(value, 16)
    ):
        raise Stop(400, "invalid_recovery_transaction", next_action=WAIT)
    return value.lower()


def require(ok):
    if not ok:
        raise Stop(409, "receipt_not_confirmed", next_action=WAIT)


def indexed(address):
    return "0x" + address[2:].lower().zfill(64)


def check(tx, receipt, block, finalized, authorization, fee):
    """One USDC authorization and immediately associated transfer. Reject ambiguity."""
    require(receipt["status"] == "0x1" and receipt["transactionHash"].lower() == tx)
    height = int(receipt["blockNumber"], 16)
    require(0 < height == int(block["number"], 16) <= int(finalized["number"], 16))
    require(
        re.fullmatch(r"0x[0-9a-f]{64}", block["hash"])
        and block["hash"] == receipt["blockHash"]
    )
    require(tx in block["transactions"])
    require(
        int(authorization["validAfter"])
        < int(block["timestamp"], 16)
        < int(authorization["validBefore"])
    )
    payer = indexed(authorization["from"])
    events = [
        e for e in receipt["logs"] if e["address"].lower() == BASE_USDC_CONTRACT.lower()
    ]
    for event in events:
        require(
            event["removed"] is False
            and event["transactionHash"].lower() == tx
            and event["blockHash"] == block["hash"]
            and event["blockNumber"] == receipt["blockNumber"]
        )
    matches = [
        i
        for i, e in enumerate(events)
        if e["topics"] == [USED, payer, authorization["nonce"].lower()]
    ]
    require(len(matches) == 1 and matches[0] + 1 < len(events))
    i = matches[0]
    before, after = events[i : i + 2]
    require(
        before["data"] == "0x"
        and int(after["logIndex"], 16) == int(before["logIndex"], 16) + 1
    )
    require(
        after["topics"] == [TRANSFER, payer, indexed(MERCHANT_EVM_WALLET)]
        and after["data"] == "0x" + format(fee, "064x")
    )
    require(sum(e["topics"][:2] == [TRANSFER, payer] for e in events) == 1)


async def verify(tx, authorization, fee):
    """Only a fixed server RPC receives a transaction hash and public block numbers."""
    endpoint = os.getenv("SCANPAY_BASE_RPC", "https://mainnet.base.org")
    try:
        async with httpx.AsyncClient(timeout=6, follow_redirects=False) as client:

            async def rpc(method, params):
                r = await client.post(
                    endpoint,
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": method,
                        "params": params,
                    },
                )
                r.raise_for_status()
                obj = r.json()
                if obj.get("id") != 1 or obj.get("jsonrpc") != "2.0" or "error" in obj:
                    raise ValueError("rpc unavailable")
                return obj["result"]

            require(await rpc("eth_chainId", []) == "0x2105")
            receipt = await rpc("eth_getTransactionReceipt", [tx])
            require(receipt is not None)
            finalized = await rpc("eth_getBlockByNumber", ["finalized", False])
            block = await rpc("eth_getBlockByNumber", [receipt["blockNumber"], False])
            check(tx, receipt, block, finalized, authorization, fee)
    except (
        httpx.HTTPError,
        AttributeError,
        KeyError,
        IndexError,
        TypeError,
        ValueError,
        OSError,
    ):
        raise Stop(503, "receipt_provider_unavailable", next_action=WAIT) from None

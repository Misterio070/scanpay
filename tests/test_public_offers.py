"""Confirm that public discovery prices match the actual unsigned HTTP routes."""

import base64
import json
from unittest.mock import patch

import pytest


@pytest.mark.parametrize("enabled", [True, False])
def test_public_resource_offers(client, enabled):
    import main

    with patch.object(main.trust, "enabled", return_value=enabled):
        manifest = client.get("/.well-known/x402").json()
        assert (
            manifest["payment_terms"]["legacy_top_level_scope"]
            == manifest["endpoints"]["scan"]
        )
        offers = manifest["resource_offers"]
        expected = {
            "quick_scan": ("/api/v1/scan/quick", 20000),
            "scan": ("/api/v1/scan", 100000),
        }
        if enabled:
            expected["delivery_check"] = ("/api/v1/trust/check", 20000)
        assert set(expected) == set(offers)
        for name, (path, amount) in expected.items():
            reply = client.get(path)
            assert reply.status_code == 402
            terms = json.loads(base64.b64decode(reply.headers["payment-required"]))
            offer = offers[name]
            assert offer["method"] == "POST"
            assert offer["resource"] == terms["resource"]
            assert offer["resource"]["url"].endswith(path)
            assert offer["accepts"] == terms["accepts"]
            assert {int(a["amount"]) for a in offer["accepts"]} == {amount}


def test_discovery_logo_and_fingerprint(client):
    path = client.get("/.well-known/ai-plugin.json").json()["logo_url"]
    reply = client.get(path)
    assert reply.status_code == 200
    assert reply.headers["content-type"].startswith("image/svg+xml")
    schema = client.get("/schemas/v2/scan-response.schema.json").json()
    fields = schema["properties"]["attestation"]["properties"]
    assert "unkeyed SHA-256" in fields["oracle_signature"]["description"]

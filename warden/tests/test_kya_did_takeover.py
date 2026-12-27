"""
KYA DID takeover (audit 2026-12-22, K1).

`POST /kya/register` upserted on conflict: re-registering someone else's DID
with the attacker's own public key overwrote `pubkey_b64` and `owner_tenant_id`
but kept `trust_score` and `kya_status=VERIFIED`. The attacker then passed the
challenge with their own key and, as the new owner, acted as that agent on the
marketplace. A DID must now be derived from its key, and an existing DID keeps
its key, owner, trust and status.
"""

from __future__ import annotations

import pytest

from warden.kya.did import did_matches_pubkey, generate_keypair


def test_did_must_be_derived_from_the_key():
    _, pub_victim, did_victim = generate_keypair()
    _, pub_attacker, _ = generate_keypair()
    assert did_matches_pubkey(did_victim, pub_victim)
    assert not did_matches_pubkey(did_victim, pub_attacker)
    assert not did_matches_pubkey(did_victim, "not base64 !!")
    assert not did_matches_pubkey(did_victim, "")


def test_verified_did_cannot_be_rebound(tmp_path):
    from warden.kya.profile import (
        DidOwnershipError,
        get_profile,
        promote_status,
        register_did,
        update_trust,
    )

    db = str(tmp_path / "kya.db")
    _, pub, did = generate_keypair()
    register_did(did, pub, "victim", db_path=db)
    promote_status(did, "VERIFIED", db_path=db)
    update_trust(did, 0.3, db_path=db)

    # Attacker's own key: refused before anything is written.
    _, pub_attacker, _ = generate_keypair()
    with pytest.raises(ValueError):
        register_did(did, pub_attacker, "attacker", db_path=db)

    # Victim's (public) key, attacker as owner: refused, nothing changes.
    with pytest.raises(DidOwnershipError):
        register_did(did, pub, "attacker", db_path=db)

    p = get_profile(did, db_path=db)
    assert p is not None
    assert (p.owner_tenant_id, p.pubkey_b64, p.kya_status) == ("victim", pub, "VERIFIED")
    assert p.trust_score == pytest.approx(0.8)


def test_reregistering_your_own_did_is_idempotent(tmp_path):
    from warden.kya.profile import promote_status, register_did

    db = str(tmp_path / "kya.db")
    _, pub, did = generate_keypair()
    register_did(did, pub, "owner", db_path=db)
    promote_status(did, "VERIFIED", db_path=db)
    again = register_did(did, pub, "owner", db_path=db)
    assert again.kya_status == "VERIFIED"
    assert register_did(did, pub, "", db_path=db).owner_tenant_id == "owner"


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("MARKETPLACE_DB_PATH", str(tmp_path / "mkt.db"))
    import warden.kya.profile as profile

    monkeypatch.setattr(profile, "_DB_PATH", str(tmp_path / "mkt.db"), raising=False)
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from warden.api.kya import router

    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def test_register_route_refuses_a_foreign_key(client):
    _, pub, did = generate_keypair()
    _, pub_attacker, _ = generate_keypair()
    assert client.post("/kya/register", json={"did": did, "pubkey_b64": pub}).status_code == 200
    resp = client.post("/kya/register", json={"did": did, "pubkey_b64": pub_attacker})
    assert resp.status_code == 422
    assert client.get(f"/kya/profile/{did}").json()["pubkey_b64"] == pub

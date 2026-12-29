"""Cargo Documents storage: sealed, one tenant's own, never overwritten by an older copy."""
from __future__ import annotations

import json
import threading
import time

import pytest

from warden.m2m_store import cargo_documents as cargo
from warden.m2m_store import closure
from warden.m2m_store.inventory import _conn, _db_lock

from . import test_ai_feeds as feeds
from . import test_slack_connect as slack
from .test_slack_connect import _as

# Borrowed fixtures: assigning them here registers them with pytest.
fresh, portal = feeds.fresh, slack.portal

URL = "/portal/cargo-documents"
IBAN = "DE89370400440532013000"


@pytest.fixture(autouse=True)
def vault(monkeypatch):
    monkeypatch.setenv("VAULT_MASTER_KEY", "cargo-documents-test-master-key-0123456789")


def _book(note=IBAN, shipments=1):
    return {"projects": [{"id": "p1", "name": "Spring order"}], "current": "s0",
            "shipments": [{"id": f"s{i}", "project": "p1", "deal": {"bankAccount": note}} for i in range(shipments)]}


def _put(portal, book, revision=0, tenant="tenant-a", owner=None, **who):
    return portal.put(URL, headers=_as(tenant, **who),
                      json={"owner": owner or tenant, "revision": revision, "book": book})


def _row(tenant="tenant-a"):
    with _db_lock, _conn() as con:
        return con.execute("SELECT * FROM m2m_cargo_documents WHERE tenant_id=?", (tenant,)).fetchone()


def test_a_book_comes_back_as_it_was_saved_and_only_to_its_tenant(portal):
    empty = portal.get(URL, headers=_as())
    assert empty.json() == {"owner": "tenant-a", "revision": 0, "updated_at": None, "book": None}
    assert empty.headers["cache-control"] == "no-store"
    assert _put(portal, _book()).json()["revision"] == 1
    kept = portal.get(URL, headers=_as()).json()
    assert kept["book"] == _book() and kept["revision"] == 1 and kept["updated_at"]
    assert portal.get(URL, headers=_as("tenant-b")).json()["book"] is None


def test_the_stored_record_is_sealed_and_bound_to_the_tenant(portal):
    _put(portal, _book())
    blob = bytes(_row()["sealed_book"])
    assert IBAN.encode() not in blob and b"Spring" not in blob
    with _db_lock, _conn() as con:
        con.execute("INSERT INTO m2m_cargo_documents SELECT 'tenant-b', revision, sealed_book, updated_at"
                    " FROM m2m_cargo_documents WHERE tenant_id='tenant-a'")
    r = portal.get(URL, headers=_as("tenant-b"))
    assert r.status_code == 503 and IBAN not in r.text
    assert "error" in cargo.export_tenant("tenant-b")["cargo_documents"]  # said, not shown as empty


def test_without_a_key_nothing_is_stored(portal, monkeypatch):
    from warden.secret_keys import InsecureKeyError

    def no_key(*_a, **_k):
        raise InsecureKeyError("no key")
    monkeypatch.setattr(cargo, "resolve_key", no_key)
    assert portal.get(URL, headers=_as()).status_code == 503  # no empty book to type into in vain
    assert _put(portal, _book()).status_code == 503
    assert _row() is None
    assert closure.export_tenant("tenant-a")["cargo_documents"] is None  # nothing stored needs no key


def test_an_older_copy_never_overwrites_a_newer_one(portal):
    _put(portal, _book("first"))
    assert _put(portal, _book("second"), revision=1).json()["revision"] == 2
    for stale in (0, 1, 7):
        r = _put(portal, _book("stale"), revision=stale)
        assert r.status_code == 409 and r.json()["detail"]["error"] == "changed_elsewhere"
    assert portal.get(URL, headers=_as()).json()["book"] == _book("second")


def test_two_first_saves_have_one_winner(fresh):
    won, lost = [], []

    def go(n):
        try:
            won.append((n, cargo.save("tenant-a", 0, _book(str(n)))))
        except cargo.CargoConflictError:
            lost.append(n)
    threads = [threading.Thread(target=go, args=(n,)) for n in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(won) == 1 and len(lost) == 3
    assert cargo.load("tenant-a")["book"] == _book(str(won[0][0]))


def test_who_may_use_it(portal):
    assert portal.get(URL).status_code == 401
    assert portal.put(URL, json={}).status_code == 401
    assert portal.get(URL, headers=_as(role="member")).status_code == 403
    assert _put(portal, _book(), role="member").status_code == 403
    # Replayed after another account signed in: refused, and stored for neither.
    r = _put(portal, _book(), tenant="tenant-b", owner="tenant-a")
    assert r.status_code == 409 and r.json()["detail"]["error"] == "other_account"
    assert _row() is None and _row("tenant-b") is None


@pytest.mark.parametrize("change", [
    {"book": None}, {"book": []}, {"book": {}}, {"revision": True}, {"revision": -1}, {"revision": "1"}, {"owner": None},
    {"book": _book() | {"shipments": []}}, {"book": _book(shipments=101)}, {"book": _book() | {"current": 5}},
    {"book": _book() | {"projects": [{}] * 51}}, {"book": _book() | {"shipments": ["x"]}},
])
def test_other_shapes_are_refused(portal, change):
    r = portal.put(URL, headers=_as(), json={"owner": "tenant-a", "revision": 0, "book": _book()} | change)
    assert r.status_code == 422, r.text
    assert _row() is None


@pytest.mark.parametrize("raw", [b"", b"[]", b"{", b"\xff", b'{"book": NaN}', b"[" * 200_000],
                         ids=["empty", "list", "cut", "not-utf8", "nan", "deep"])
def test_a_broken_body_is_refused(portal, raw):
    assert portal.put(URL, headers=_as(), content=raw).status_code == 422


def test_size_and_odd_text(portal, monkeypatch):
    half = json.dumps({"owner": "tenant-a", "revision": 0, "book": _book("a\ud83d")})
    assert portal.put(URL, headers=_as(), content=half).status_code == 200  # half of an emoji
    assert portal.get(URL, headers=_as()).json()["book"]["shipments"][0]["deal"]["bankAccount"] == "a?"
    monkeypatch.setattr(cargo, "MAX_BYTES", 500)
    assert _put(portal, _book("x" * 600), revision=1).status_code == 413


def test_the_account_export_holds_it_and_closing_removes_only_ones_own(portal):
    _put(portal, _book())
    _put(portal, _book("other"), tenant="tenant-b")
    data = closure.export_tenant("tenant-a")
    assert data["stores"] == []  # the screen works without a store
    assert data["cargo_documents"]["shipments"][0]["deal"]["bankAccount"] == IBAN
    assert "sealed" not in closure.dumps(data)
    assert closure.purge_tenant("tenant-a")["cargo_documents"] == 1
    assert _row() is None and _row("tenant-b") is not None


def test_a_save_delayed_past_the_closure_mark_is_never_written(portal, monkeypatch):
    assert cargo.CLOSED_FOR.total_seconds() > 10 * cargo.SAVE_WITHIN  # every save in time still meets the mark
    closure.purge_tenant("tenant-a")
    began = time.monotonic()
    monkeypatch.setattr(cargo, "CLOSED_FOR", cargo.timedelta(0))  # the mark has run out
    clock = type("Clock", (), {"monotonic": staticmethod(lambda: began + cargo.SAVE_WITHIN + 1)})
    with monkeypatch.context() as m:
        m.setattr(cargo, "time", clock)
        with pytest.raises(cargo.CargoLateError):
            cargo.save("tenant-a", 0, _book(), began)
    assert _row() is None
    with monkeypatch.context() as m:
        m.setattr(cargo, "SAVE_WITHIN", -1.0)
        assert _put(portal, _book()).status_code == 408
    assert _row() is None
    assert _put(portal, _book()).status_code == 200  # a closure that failed does not lock the account out


def test_a_slow_sign_in_check_counts_towards_the_deadline(portal, monkeypatch):
    from warden import portal_router as pr

    def slow(*_):
        time.sleep(1.5)  # the account may be closed, and its mark gone, by the time this answers
        return True
    monkeypatch.setattr(pr.acct, "session_active", slow)
    monkeypatch.setattr(cargo, "SAVE_WITHIN", 1.0)
    who = {"Authorization": f"Bearer {pr._issue_access_token('u1', 'tenant-a', 'owner', 'session-1')}"}
    body = {"owner": "tenant-a", "revision": 0, "book": _book()}
    assert portal.put(URL, headers=who, json=body).status_code == 408
    assert _row() is None


def test_a_first_save_under_way_does_not_outlive_the_account(fresh, monkeypatch):
    closure.purge_tenant("tenant-a")
    with pytest.raises(cargo.CargoConflictError):
        cargo.save("tenant-a", 0, _book())
    assert _row() is None
    assert cargo.save("tenant-b", 0, _book())["revision"] == 1  # nobody else is held up
    # The mark is short-lived, and the next closure sweeps old ones.
    monkeypatch.setattr(cargo, "CLOSED_FOR", cargo.timedelta(0))
    assert cargo.save("tenant-a", 0, _book())["revision"] == 1
    closure.purge_tenant("tenant-b")
    with _db_lock, _conn() as con:
        assert [r["tenant_id"] for r in con.execute("SELECT tenant_id FROM m2m_cargo_closed")] == ["tenant-b"]


def test_shared_containers_are_kept_and_an_old_page_cannot_erase_them(portal):
    old = _book()
    assert _put(portal, old).status_code == 200  # nothing to lose yet
    new = {**old, "containers": [{"id": "c1", "items": [{"shipment": "s0"}]}]}
    assert _put(portal, new, revision=1).json()["revision"] == 2
    assert portal.get(URL, headers=_as()).json()["book"] == new
    assert _put(portal, old, revision=2).status_code == 409  # a page from before there were containers
    assert portal.get(URL, headers=_as()).json()["book"] == new
    assert cargo.export_tenant("tenant-a")["cargo_documents"]["containers"] == new["containers"]
    assert _put(portal, {**new, "containers": []}, revision=2).json()["revision"] == 3  # emptied on purpose


@pytest.mark.parametrize("containers", [None, {}, ["x"], [{}] * (cargo.MAX_CONTAINERS + 1)])
def test_containers_of_another_shape_are_refused(portal, containers):
    assert _put(portal, {**_book(), "containers": containers}).status_code == 422
    assert _row() is None

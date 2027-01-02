"""`scripts/finops_report.py` reports on the plans that are sold.

Pro and Enterprise were withdrawn on 2026-11-14 and have no price, but the
report still listed them, so it failed with ``KeyError: 'pro'`` before it
printed anything, including the node-capacity section.
"""
from __future__ import annotations

import importlib.util
import pathlib

from warden.billing.pricing import SOLD_TIERS


def _report():
    path = pathlib.Path(__file__).resolve().parents[2] / "scripts" / "finops_report.py"
    spec = importlib.util.spec_from_file_location("_finops_report_tiers", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_unit_economics_covers_exactly_the_sold_plans():
    rows = _report().unit_economics()
    assert [r["tier"] for r in rows] == list(SOLD_TIERS)
    assert all(r["usd_per_month"] is not None for r in rows)

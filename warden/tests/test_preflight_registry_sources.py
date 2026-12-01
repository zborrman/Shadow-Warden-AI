"""SP-05: a Listing Preflight rule with no source link may not claim a basis."""
import re
from pathlib import Path

SIM = Path(__file__).resolve().parents[2] / "portal" / "public" / "preflight" / "sim.html"
RULE = re.compile(r"\{id:'(?P<id>[A-Z0-9-]+)',domain:[^\n]*?verified:'(?P<basis>[^']*)',source:'(?P<source>[^']*)'")


def test_a_rule_names_its_source_or_says_it_has_none():
    rules = RULE.findall(SIM.read_text(encoding="utf-8"))
    assert len(rules) >= 11, "the registry was not read"
    for rule_id, basis, source in rules:
        if source:
            assert source.startswith("https://"), rule_id
            assert basis in {"official", "reported"}, rule_id
        else:
            assert basis == "source not confirmed", rule_id


def test_the_page_no_longer_says_every_rule_was_checked():
    text = SIM.read_text(encoding="utf-8")
    assert "checked against sources" not in text
    assert "are listed with their sources" not in text

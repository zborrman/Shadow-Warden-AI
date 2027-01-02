"""k6/evolution_exclusion.py: the load-test tenant joins the list compose reads, and
the cleanup puts .env back byte for byte."""
from __future__ import annotations

import importlib.util
import stat
import sys
from pathlib import Path

import pytest

_PATH = Path(__file__).parents[2] / "k6" / "evolution_exclusion.py"
_spec = importlib.util.spec_from_file_location("evolution_exclusion", _PATH)
assert _spec and _spec.loader
ex = importlib.util.module_from_spec(_spec)
sys.modules["evolution_exclusion"] = ex
_spec.loader.exec_module(ex)

T = "loadtest-20261229"


def _names(text: str) -> list[str]:
    return ex.current_names(text.splitlines(keepends=True))[1]


@pytest.mark.parametrize("env, expected", [
    ("A=1\n", ["github-ci", T]),                                       # no line
    ("EVOLUTION_EXCLUDED_TENANTS=\n", ["github-ci", T]),               # empty = default
    ("EVOLUTION_EXCLUDED_TENANTS=  \n", ["github-ci", T]),
    ('EVOLUTION_EXCLUDED_TENANTS=""\n', ["github-ci", T]),
    ("EVOLUTION_EXCLUDED_TENANTS=github-ci,service-a\n", ["github-ci", "service-a", T]),
    ("export EVOLUTION_EXCLUDED_TENANTS=github-ci,service-a\n", ["github-ci", "service-a", T]),
    ("  EVOLUTION_EXCLUDED_TENANTS = github-ci , service-a \n", ["github-ci", "service-a", T]),
    ('EVOLUTION_EXCLUDED_TENANTS="service-a"\n', ["service-a", T]),
    ("EVOLUTION_EXCLUDED_TENANTS='service-a'\n", ["service-a", T]),
    ("EVOLUTION_EXCLUDED_TENANTS=service-a # kept for CI\n", ["service-a", T]),
    (f"EVOLUTION_EXCLUDED_TENANTS=service-a,{T}\n", ["service-a", T]),  # no duplicate
])
def test_the_tenant_joins_the_list_compose_reads(env, expected):
    out = ex.with_tenant(env, T)
    assert _names(out) == expected
    assert sum(1 for line in out.splitlines() if "EVOLUTION_EXCLUDED_TENANTS" in line) == 1


def test_the_line_compose_reads_is_the_last_one_and_it_is_replaced_in_place():
    env = ("A=1\nEVOLUTION_EXCLUDED_TENANTS=old\nB=2\n"
           "export EVOLUTION_EXCLUDED_TENANTS=github-ci,service-a\nC=3")
    out = ex.with_tenant(env, T)
    assert out.splitlines() == [
        "A=1", "B=2", f"EVOLUTION_EXCLUDED_TENANTS=github-ci,service-a,{T}", "C=3"]


def test_a_file_without_a_final_newline_gets_one_before_the_new_line():
    out = ex.with_tenant("A=1", T)
    assert out == f"A=1\nEVOLUTION_EXCLUDED_TENANTS=github-ci,{T}\n"


def test_add_then_restore_gives_back_the_same_bytes_and_mode(tmp_path, capsys):
    env = tmp_path / ".env"
    before = b"SECRET=do-not-print\nexport EVOLUTION_EXCLUDED_TENANTS='service-a'\n"
    env.write_bytes(before)
    env.chmod(0o600)
    assert ex.add(env, T) == 0
    assert _names(env.read_text()) == ["service-a", T]
    assert stat.S_IMODE(env.stat().st_mode) == stat.S_IMODE((tmp_path / ".env.pre-loadtest").stat().st_mode)
    assert ex.restore(env) == 0
    assert env.read_bytes() == before
    assert not (tmp_path / ".env.pre-loadtest").exists()
    assert "do-not-print" not in capsys.readouterr().out


def test_add_refuses_a_second_run_over_an_unrestored_backup(tmp_path):
    env = tmp_path / ".env"
    env.write_text("A=1\n")
    assert ex.add(env, T) == 0
    assert ex.add(env, "loadtest-2") == 2
    assert _names(env.read_text()) == ["github-ci", T]


@pytest.mark.parametrize("bad", ["", "a b", "x;rm", "-flag", "a" * 200])
def test_add_refuses_a_name_that_is_not_a_tenant_id(tmp_path, bad):
    env = tmp_path / ".env"
    env.write_text("A=1\n")
    assert ex.add(env, bad) == 2
    assert env.read_text() == "A=1\n"
    assert not (tmp_path / ".env.pre-loadtest").exists()


def test_restore_without_a_backup_changes_nothing(tmp_path):
    env = tmp_path / ".env"
    env.write_text("A=1\n")
    assert ex.restore(env) == 2
    assert env.read_text() == "A=1\n"

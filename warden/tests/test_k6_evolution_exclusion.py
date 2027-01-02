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


@pytest.mark.parametrize("line", [
    "EVOLUTION_EXCLUDED_TENANTS='github-ci,\nservice-a'\n",          # multi-line single quote
    'EVOLUTION_EXCLUDED_TENANTS="github-ci,\nservice-a"\n',          # multi-line double quote
    "EVOLUTION_EXCLUDED_TENANTS='github-ci\n",                       # never closed
    'EVOLUTION_EXCLUDED_TENANTS="${OPTIONAL:-}"\n',                  # interpolation
    "EVOLUTION_EXCLUDED_TENANTS=$OTHER,github-ci\n",
    "export EVOLUTION_EXCLUDED_TENANTS=github-ci,$SVC # x\n",
    "EVOLUTION_EXCLUDED_TENANTS=github-ci,a\\b\n",                    # not a tenant id
])
def test_a_value_compose_reads_differently_is_refused_before_any_write(tmp_path, line, capsys):
    env = tmp_path / ".env"
    before = ("SECRET=keep-me\n" + line).encode()
    env.write_bytes(before)
    assert ex.add(env, T) == 2
    assert env.read_bytes() == before
    assert not (tmp_path / ".env.pre-loadtest").exists()
    assert list(tmp_path.iterdir()) == [env]            # no temp file left behind
    assert "keep-me" not in capsys.readouterr().err


def test_a_dollar_in_another_line_is_left_alone(tmp_path):
    env = tmp_path / ".env"
    env.write_bytes(b"DB_PASSWORD=pa$$word\nEVOLUTION_EXCLUDED_TENANTS=service-a\n")
    assert ex.add(env, T) == 0
    assert env.read_bytes() == f"DB_PASSWORD=pa$$word\nEVOLUTION_EXCLUDED_TENANTS=service-a,{T}\n".encode()


def test_crlf_files_keep_crlf(tmp_path):
    env = tmp_path / ".env"
    env.write_bytes(b"A=1\r\nEVOLUTION_EXCLUDED_TENANTS=service-a\r\n")
    assert ex.add(env, T) == 0
    assert env.read_bytes() == f"A=1\r\nEVOLUTION_EXCLUDED_TENANTS=service-a,{T}\r\n".encode()


def test_a_failed_backup_write_leaves_no_backup_and_no_temp_file(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_bytes(b"A=1\n")

    def boom(fd):
        raise OSError("disk full")

    monkeypatch.setattr(ex.os, "fsync", boom)
    with pytest.raises(OSError):
        ex.add(env, T)
    assert env.read_bytes() == b"A=1\n"
    assert list(tmp_path.iterdir()) == [env]


def test_the_backup_is_created_private_before_it_gets_the_original_mode(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_bytes(b"A=1\n")
    seen = []
    real_chmod = ex.os.chmod

    def spy(path, mode):
        seen.append(stat.S_IMODE(Path(path).stat().st_mode))
        real_chmod(path, mode)

    monkeypatch.setattr(ex.os, "chmod", spy)
    assert ex.add(env, T) == 0
    if ex.os.name == "posix":
        assert seen and all(m == 0o600 for m in seen)
    assert len(seen) == 2                                # backup, then .env

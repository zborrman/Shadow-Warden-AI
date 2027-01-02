#!/usr/bin/env python3
"""Add a load-test tenant to EVOLUTION_EXCLUDED_TENANTS in .env for one run.

    python3 k6/evolution_exclusion.py add loadtest-20261229      # before the run
    python3 k6/evolution_exclusion.py restore                    # cleanup

`add` copies .env to .env.pre-loadtest (mode kept) and then rewrites .env in
place, atomically, so that EVOLUTION_EXCLUDED_TENANTS holds the list compose
used before the run plus the test tenant:

- the line may carry `export`, spaces around `=`, quotes, or a trailing
  `# comment` after an unquoted value - it is still found;
- an empty value, or no line at all, means compose used its default
  (github-ci), so the new list starts from github-ci;
- the names are kept in order without duplicates, and the new line replaces
  the one compose would have read (the last one); earlier duplicate lines are
  dropped, since compose ignored them anyway.

`restore` puts .env.pre-loadtest back over .env with one atomic rename, so
the file is exactly what it was before the run. Edits made to .env during
the run are lost with it; make none.

It prints names only, never another line of .env.
"""
from __future__ import annotations

import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

KEY = "EVOLUTION_EXCLUDED_TENANTS"
COMPOSE_DEFAULT = "github-ci"
BACKUP_SUFFIX = ".pre-loadtest"
_LINE = re.compile(r"^\s*(?:export\s+)?" + KEY + r"\s*=(.*)$")
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")


def _value(raw: str) -> str:
    """The value compose reads from the text after `=`."""
    raw = raw.strip()
    if raw[:1] in ("'", '"'):
        end = raw.find(raw[0], 1)
        return raw[1:end] if end > 0 else raw[1:]
    # Unquoted: a `#` after whitespace starts a comment.
    return re.split(r"\s+#", raw, maxsplit=1)[0].strip()


def current_names(lines: list[str]) -> tuple[list[int], list[str]]:
    """Indexes of every KEY line and the names compose uses now."""
    idx = [i for i, line in enumerate(lines) if _LINE.match(line.rstrip("\r\n"))]
    value = ""
    if idx:
        match = _LINE.match(lines[idx[-1]].rstrip("\r\n"))
        assert match is not None
        value = _value(match.group(1))
    names = [n.strip() for n in value.split(",") if n.strip()]
    return idx, names or [COMPOSE_DEFAULT]


def with_tenant(text: str, tenant: str) -> str:
    """The .env text with `tenant` added to the list compose would read."""
    lines = text.splitlines(keepends=True)
    idx, names = current_names(lines)
    unique: list[str] = []
    for name in [*names, tenant]:
        if name not in unique:
            unique.append(name)
    newline = "\r\n" if lines and lines[0].endswith("\r\n") else "\n"
    new = f"{KEY}={','.join(unique)}{newline}"
    if idx:
        lines[idx[-1]] = new
        for i in reversed(idx[:-1]):
            del lines[i]
    else:
        if lines and not lines[-1].endswith(("\n", "\r")):
            lines[-1] += newline
        lines.append(new)
    return "".join(lines)


def _write_atomic(path: Path, text: str) -> None:
    mode = path.stat().st_mode & 0o7777
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".env.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def add(env: Path, tenant: str) -> int:
    if not _NAME.match(tenant):
        print(f"not a tenant id: {tenant!r}", file=sys.stderr)
        return 2
    backup = env.with_name(env.name + BACKUP_SUFFIX)
    if backup.exists():
        print(f"{backup} exists: restore or remove it first", file=sys.stderr)
        return 2
    if not env.exists():
        print(f"no {env}: run it from the compose directory", file=sys.stderr)
        return 2
    text = env.read_text(encoding="utf-8")
    shutil.copy2(env, backup)
    _write_atomic(env, with_tenant(text, tenant))
    _, names = current_names(env.read_text(encoding="utf-8").splitlines(keepends=True))
    print(f"{KEY}={','.join(names)}  (backup: {backup.name})")
    return 0


def restore(env: Path) -> int:
    backup = env.with_name(env.name + BACKUP_SUFFIX)
    if not backup.exists():
        print(f"no {backup.name}: nothing to restore", file=sys.stderr)
        return 2
    os.replace(backup, env)
    text = env.read_text(encoding="utf-8")
    _, names = current_names(text.splitlines(keepends=True))
    print(f"restored; compose now reads {KEY}={','.join(names)}")
    return 0


def main(argv: list[str]) -> int:
    env = Path(os.environ.get("ENV_FILE", ".env"))
    if len(argv) == 2 and argv[0] == "add":
        return add(env, argv[1])
    if len(argv) == 1 and argv[0] == "restore":
        return restore(env)
    print(__doc__.split("\n\n")[1], file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

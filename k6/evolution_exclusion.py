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
  dropped, since compose ignored them anyway;
- a value this script cannot read the way compose does is refused (exit 2)
  before anything is written: a quote that does not close on its line
  (a multi-line value), any `$` (compose would interpolate it), or a name
  that is not a plain tenant id. Only this key's line is checked; `$` in
  other lines of .env is left alone.

The backup and the new .env are each written to a private temporary file in
the same directory (mode 0600), flushed and fsynced, checked for size, given
the original file's mode and only then renamed into place, so neither can be
left half-written or readable by others on the way.

`restore` puts .env.pre-loadtest back over .env with one atomic rename, so
the file is exactly what it was before the run. Edits made to .env during
the run are lost with it; make none.

It prints names only, never another line of .env.
"""
from __future__ import annotations

import os
import re
import sys
import tempfile
from pathlib import Path

KEY = "EVOLUTION_EXCLUDED_TENANTS"
COMPOSE_DEFAULT = "github-ci"
BACKUP_SUFFIX = ".pre-loadtest"
_LINE = re.compile(r"^\s*(?:export\s+)?" + KEY + r"\s*=(.*)$")
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")


class UnsupportedValueError(ValueError):
    """The KEY line holds a value this script will not guess at."""


def _value(raw: str) -> str:
    """The value compose reads from the text after `=`."""
    raw = raw.strip()
    if "$" in raw:
        raise UnsupportedValueError(
            f"{KEY} contains '$': compose would interpolate it; set a literal list first")
    if raw[:1] in ("'", '"'):
        end = raw.find(raw[0], 1)
        if end < 0:
            raise UnsupportedValueError(
                f"{KEY} opens a quote that does not close on its line (multi-line value)")
        return raw[1:end]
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
    for name in names:
        if not _NAME.match(name):
            raise UnsupportedValueError(f"{KEY} holds a name that is not a tenant id: {name!r}")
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


def _write_atomic(path: Path, data: bytes, mode: int) -> None:
    """Write `data` to `path` via a private temp file in the same directory."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
            if os.fstat(fh.fileno()).st_size != len(data):
                raise OSError(f"short write to {tmp}")
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    _fsync_dir(path.parent)


def _fsync_dir(directory: Path) -> None:
    if os.name != "posix":
        return
    dfd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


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
    data = env.read_bytes()
    try:
        new = with_tenant(data.decode("utf-8"), tenant)
    except UnsupportedValueError as exc:
        print(f"{exc}; .env not changed", file=sys.stderr)
        return 2
    mode = env.stat().st_mode & 0o7777
    _write_atomic(backup, data, mode)
    _write_atomic(env, new.encode("utf-8"), mode)
    _, names = current_names(new.splitlines(keepends=True))
    print(f"{KEY}={','.join(names)}  (backup: {backup.name})")
    return 0


def restore(env: Path) -> int:
    backup = env.with_name(env.name + BACKUP_SUFFIX)
    if not backup.exists():
        print(f"no {backup.name}: nothing to restore", file=sys.stderr)
        return 2
    os.replace(backup, env)
    _fsync_dir(env.parent)
    _, names = current_names(env.read_bytes().decode("utf-8").splitlines(keepends=True))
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

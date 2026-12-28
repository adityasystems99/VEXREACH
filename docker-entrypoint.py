"""Initialize the Railway volume as root, then run the API without root privileges."""

from __future__ import annotations

import os
import sys
from pathlib import Path

DATA_ROOT = Path("/data").resolve()
APP_UID = 10001
APP_GID = 10001


def _volume_path(value: str, name: str) -> Path:
    path = Path(value)
    if not path.is_absolute():
        raise RuntimeError(f"{name} must be an absolute path under /data")
    resolved = path.resolve()
    if resolved == DATA_ROOT or DATA_ROOT not in resolved.parents:
        raise RuntimeError(f"{name} must be located under /data")
    return resolved


def _chown_directory(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    current = path
    while current != DATA_ROOT:
        os.chown(current, APP_UID, APP_GID)
        current = current.parent
    os.chown(DATA_ROOT, APP_UID, APP_GID)


def _chown_tree(path: Path) -> None:
    for root, directories, files in os.walk(path, topdown=True, followlinks=False):
        os.chown(root, APP_UID, APP_GID)
        entries = [Path(root) / name for name in directories + files]
        directories[:] = [
            name for name in directories if not (Path(root) / name).is_symlink()
        ]
        for entry in entries:
            if not entry.is_symlink():
                os.chown(entry, APP_UID, APP_GID)


def _prepare_volume() -> None:
    storage_path = _volume_path(
        os.environ["VEXREACH_STORAGE_PATH"], "VEXREACH_STORAGE_PATH"
    )
    output_path = _volume_path(
        os.environ["VEXREACH_DEFAULT_OUTPUT_DIR"], "VEXREACH_DEFAULT_OUTPUT_DIR"
    )
    DATA_ROOT.mkdir(parents=True, exist_ok=True)
    _chown_directory(storage_path.parent)
    _chown_directory(output_path)
    _chown_tree(output_path)

    for path in (storage_path, Path(f"{storage_path}-wal"), Path(f"{storage_path}-shm")):
        if path.exists():
            os.chown(path, APP_UID, APP_GID)


def main() -> None:
    os.environ.setdefault("VEXREACH_API_AUTH_ENABLED", "true")
    if not sys.argv[1:]:
        try:
            port = int(os.environ.get("PORT", "8000"))
        except ValueError as exc:
            raise SystemExit("PORT must be an integer from 1 to 65535") from exc
        if not 1 <= port <= 65535:
            raise SystemExit("PORT must be an integer from 1 to 65535")
        command = [
            sys.executable,
            "-m",
            "uvicorn",
            "apps.api.main:app",
            "--host",
            "0.0.0.0",  # noqa: S104 - the Railway ingress needs a public listener.
            "--port",
            str(port),
        ]
    else:
        command = sys.argv[1:]

    if os.geteuid() == 0:
        _prepare_volume()
        os.setgroups([])
        os.setgid(APP_GID)
        os.setuid(APP_UID)

    os.execvpe(command[0], command, os.environ)  # noqa: S606 - replace the root wrapper.


if __name__ == "__main__":
    main()

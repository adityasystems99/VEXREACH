"""Read-only Git commit / dirty-tree detection that cannot execute code from the target repository.

A plain ``git status`` inside an untrusted repository can run attacker-controlled programs:
``core.fsmonitor``, hooks, and clean/smudge filter drivers declared through ``.gitattributes``
are all honored from the repository's own config. This module therefore invokes git with:

* ``--attr-source=<empty tree>`` so no ``.gitattributes`` are read (no filter drivers run),
* ``core.fsmonitor=false`` and an empty ``core.hooksPath``,
* ``GIT_CONFIG_NOSYSTEM`` / ``GIT_CONFIG_GLOBAL`` pointing at the null device,
* ``GIT_OPTIONAL_LOCKS=0`` so the index is never rewritten,
* ``--ignore-submodules=all`` so nested repositories (with their own config) are not entered,
* a hard timeout.

Git's ``safe.directory`` ownership protection is deliberately left enabled. Any failure yields
``dirty=None`` (unknown), never ``dirty=False``.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

_EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
_COMMIT_RE = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")

GitDetection = Literal["git", "not_a_repository", "git_unavailable", "error"]


@dataclass(frozen=True)
class GitState:
    """Commit identity and working-tree cleanliness of an analyzed source tree."""

    commit: str | None
    dirty: bool | None
    detection: GitDetection
    detail: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {"commit": self.commit, "dirty": self.dirty, "detection": self.detection}


def _hardened_env() -> dict[str, str]:
    # GIT_CEILING_DIRECTORIES only limits repository discovery, so it is safe to honor.
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("GIT_") or k == "GIT_CEILING_DIRECTORIES"
    }
    env.update(
        {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_OPTIONAL_LOCKS": "0",
            "LC_ALL": "C",
        }
    )
    return env


_LINE_ENDING_VALUES = {
    "core.autocrlf": {"true", "false", "input"},
    "core.eol": {"lf", "crlf", "native"},
}


def _analyst_line_ending_overrides(git: str, timeout: float) -> list[str]:
    """Line-ending settings from the analyst's own system/global config (never the target repo's).

    System/global config is ignored for safety, but these two non-executing settings decide how
    the index was written (Git for Windows defaults to core.autocrlf=true). Without them a freshly
    committed CRLF checkout can be misreported as dirty. Values are validated against a fixed set.
    """
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update({"GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C"})
    overrides: dict[str, str] = {}
    for scope in ("--system", "--global"):  # later scope wins, as in git itself
        for key, allowed in _LINE_ENDING_VALUES.items():
            try:
                out = subprocess.run(  # noqa: S603 - fixed argv, reads one config file
                    [git, "config", scope, "--get", key],
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    check=False,
                    cwd=os.path.abspath(os.sep),
                )
            except (OSError, subprocess.TimeoutExpired):
                continue
            value = out.stdout.strip().lower()
            if out.returncode == 0 and value in allowed:
                overrides[key] = value
    args: list[str] = []
    for key, value in sorted(overrides.items()):
        args += ["-c", f"{key}={value}"]
    return args


def _git(
    git: str, repo: Path, args: list[str], timeout: float, extra_config: list[str] | None = None
) -> subprocess.CompletedProcess[str]:
    cmd = [
        git,
        f"--attr-source={_EMPTY_TREE}",
        *(extra_config or []),
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=",
        "-c",
        "core.untrackedCache=false",
        "-c",
        "status.submoduleSummary=false",
        "-C",
        str(repo),
        *args,
    ]
    return subprocess.run(  # noqa: S603 - fixed argv, no shell
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=_hardened_env(),
        stdin=subprocess.DEVNULL,
        check=False,
    )


def detect_git_state(path: Path | str, *, timeout_seconds: float = 15.0) -> GitState:
    """Return the HEAD commit and dirty state of ``path`` without trusting repository config."""
    repo = Path(path)
    if not repo.exists():
        return GitState(None, None, "error", "path does not exist")
    if repo.is_file():
        repo = repo.parent
    git = shutil.which("git")
    if git is None:
        return GitState(None, None, "git_unavailable", "git executable not found")
    try:
        inside = _git(git, repo, ["rev-parse", "--is-inside-work-tree"], timeout_seconds)
        if inside.returncode != 0 or inside.stdout.strip() != "true":
            return GitState(None, None, "not_a_repository", inside.stderr.strip()[:200] or None)
        head = _git(git, repo, ["rev-parse", "--verify", "HEAD"], timeout_seconds)
        commit = head.stdout.strip() if head.returncode == 0 else None
        if commit is not None and not _COMMIT_RE.match(commit):
            return GitState(None, None, "error", "unexpected rev-parse output")
        status = _git(
            git,
            repo,
            ["status", "--porcelain=v1", "--untracked-files=normal", "--ignore-submodules=all"],
            timeout_seconds,
            _analyst_line_ending_overrides(git, timeout_seconds),
        )
        if status.returncode != 0:
            return GitState(commit, None, "error", status.stderr.strip()[:200] or None)
        return GitState(commit, bool(status.stdout.strip()), "git")
    except subprocess.TimeoutExpired:
        return GitState(None, None, "error", "git timed out")
    except OSError as exc:
        return GitState(None, None, "error", type(exc).__name__)

"""CLI test runner whose captured output is free of ANSI styling.

Typer forces Rich terminal styling when GITHUB_ACTIONS / FORCE_COLOR / PY_COLORS is
set (read once at import time), which splits option names such as ``--output`` with
escape codes. Stripping them keeps help-text assertions independent of the host.
"""

import re
from typing import Any

from click.testing import Result
from typer.testing import CliRunner

_ANSI = re.compile(rb"\x1b\[[0-9;?]*[ -/]*[@-~]")


class PlainCliRunner(CliRunner):
    def invoke(self, *args: Any, **kwargs: Any) -> Result:
        result = super().invoke(*args, **kwargs)
        for attr in ("stdout_bytes", "stderr_bytes", "output_bytes"):
            raw = getattr(result, attr, None)
            if isinstance(raw, bytes):
                setattr(result, attr, _ANSI.sub(b"", raw))
        return result

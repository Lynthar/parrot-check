"""Write an output file only after it validates, replacing the old one atomically."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Callable

__all__ = ["publish_text"]


def publish_text(path: Path, text: str, validate: Callable[[str, str | None], None]) -> None:
    """Replace `path` with `text` once `validate(text, old text or None)` returns.

    Whatever `validate` raises propagates, and the existing file is then left untouched.
    """
    old = path.read_text(encoding="utf-8") if path.exists() else None
    validate(text, old)
    path.parent.mkdir(parents=True, exist_ok=True)
    pending = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n", dir=path.parent,
                                         delete=False) as stream:
            pending = Path(stream.name)
            stream.write(text)
        os.chmod(pending, path.stat().st_mode & 0o777 if path.exists() else 0o644)
        pending.replace(path)
    finally:
        if pending is not None and pending.exists():
            pending.unlink()

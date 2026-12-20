"""Allow ``python -m mcpgov ...`` (used when the ``mcpgov`` script is not on PATH).

Imports only ``mcpgov.cli`` lazily inside ``_run`` so the zero-Pydantic ``wrap`` fast path
is preserved: ``cli`` itself defers every Pydantic-bearing module until a subcommand needs it.
"""

from __future__ import annotations

import sys


def _run() -> int:
    from mcpgov.cli import main

    return main()


if __name__ == "__main__":
    sys.exit(_run())

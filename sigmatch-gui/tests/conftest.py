from __future__ import annotations

import os
import sys
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

# The end-to-end tests in this suite exercise the GUI against the real
# sigmatch IPC server.  Keep the engine importable when the repository's
# sibling checkout is present; the packaged GUI itself never imports it.
ENGINE_ROOT = PROJECT_ROOT.parent / "sigmatch"
if ENGINE_ROOT.is_dir() and str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

#!/usr/bin/env python3
"""
Backward-compatible wrapper for CDP 7.1.9 rule migration.

Prefer: python3 scripts/migrate_rules.py --profile 7.1.9
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

if __name__ == "__main__":
    script = Path(__file__).resolve().parent / "migrate_rules.py"
    cmd = [sys.executable, str(script), "--profile", "7.1.9", *sys.argv[1:]]
    raise SystemExit(subprocess.call(cmd))

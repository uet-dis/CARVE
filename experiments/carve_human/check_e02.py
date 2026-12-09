#!/usr/bin/env python3
"""Compatibility entry point; E02 implementation is now in carve_e02."""
import runpy
import sys
from pathlib import Path

target = Path(__file__).resolve().parents[1] / "carve_e02" / "check_e02.py"
sys.path.insert(0, str(target.parent))
runpy.run_path(str(target), run_name="__main__")

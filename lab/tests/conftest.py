"""Make `import server` work with `python3 -m pytest lab/tests` and `pytest lab/tests` alike."""

import sys
from pathlib import Path

LAB_DIR = str(Path(__file__).resolve().parent.parent)
if LAB_DIR not in sys.path:
    sys.path.insert(0, LAB_DIR)

"""Regenera la fotografía de la visibilidad (tests/golden/visibilidad.json).

Úsalo SOLO cuando un cambio en la visibilidad sea intencional; revisa el diff antes de commitear.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
from golden_snapshot import GOLDEN, snapshot  # noqa: E402

GOLDEN.parent.mkdir(parents=True, exist_ok=True)
GOLDEN.write_text(json.dumps(snapshot(), indent=1, sort_keys=True, ensure_ascii=False) + "\n",
                  encoding="utf-8")
print(f"Fotografía actualizada: {GOLDEN}")

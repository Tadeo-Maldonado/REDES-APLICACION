"""Red de regresión: la visibilidad debe comportarse exactamente igual que en la fotografía."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from golden_snapshot import GOLDEN, snapshot  # noqa: E402


def _diff(a, b, path="", out=None, limit=15):
    out = [] if out is None else out
    if len(out) >= limit:
        return out
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a or k not in b:
                out.append(f"{path}/{k}: {'falta' if k not in b else 'sobra'}")
            else:
                _diff(a[k], b[k], f"{path}/{k}", out, limit)
    elif isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        for i, (x, y) in enumerate(zip(a, b)):
            _diff(x, y, f"{path}[{i}]", out, limit)
    elif a != b:
        out.append(f"{path}: esperado {json.dumps(a, ensure_ascii=False)[:160]} · "
                   f"obtenido {json.dumps(b, ensure_ascii=False)[:160]}")
    return out


def test_visibilidad_sin_cambios():
    expected = json.loads(GOLDEN.read_text(encoding="utf-8"))
    got = snapshot()
    diffs = _diff(expected, got)
    assert not diffs, ("La visibilidad cambió. Si fue intencional, corre "
                       "`python tools/update_golden.py` y revisa el diff:\n  " + "\n  ".join(diffs))

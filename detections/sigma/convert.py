"""Convertit les règles Sigma du laboratoire en SPL (detections/sigma/spl/).

python detections/sigma/convert.py           écrit les fichiers .spl
python detections/sigma/convert.py --check   échoue si un .spl n'est pas à jour (CI)
"""

from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "pipeline"))

from lab_pipeline import lab_pipeline  # noqa: E402
from sigma.backends.splunk import SplunkBackend  # noqa: E402
from sigma.collection import SigmaCollection  # noqa: E402


def convert(rule_path: Path) -> str:
    backend = SplunkBackend(processing_pipeline=lab_pipeline())
    queries = backend.convert(SigmaCollection.from_yaml(rule_path.read_text(encoding="utf-8")))
    return "\n".join(queries) + "\n"


def main(argv: list[str]) -> int:
    check = "--check" in argv
    stale = []
    for rule in sorted((HERE / "rules").glob("*.yml")):
        target = HERE / "spl" / f"{rule.stem}.spl"
        query = convert(rule)
        if check:
            if not target.exists() or target.read_text(encoding="utf-8") != query:
                stale.append(target.name)
        else:
            target.write_text(query, encoding="utf-8", newline="\n")
            print(f"{rule.name} → {target.name}")
    if stale:
        print("SPL à régénérer (python detections/sigma/convert.py) : " + ", ".join(stale))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

#!/usr/bin/env python3
"""Exporte les indicateurs MISP vers les capteurs du SOC (lot 9).

  misp_export.py suricata|zeek|splunk --url URL --key-file F --out FICHIER
  (destinations : misp.rules de Suricata, misp.intel de Zeek, misp_ioc.csv de Splunk)

API : POST /attributes/restSearch (to_ids = 1, attributes publiables), clé
d'API dans l'en-tête Authorization, TLS vérifié avec l'AC du laboratoire.
Écriture ATOMIQUE (fichier temporaire puis renommage) : un capteur ne lit
jamais un fichier à moitié écrit, et si MISP ne répond pas, l'ancien fichier
reste en place. Bibliothèque standard uniquement.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import ssl
import sys
import tempfile
import urllib.request
from pathlib import Path

CA = "/etc/lab/pki/ca.crt"
# Types MISP → types du framework Intel de Zeek (les autres sont ignorés).
ZEEK_TYPES = {
    "ip-src": "Intel::ADDR",
    "ip-dst": "Intel::ADDR",
    "domain": "Intel::DOMAIN",
    "hostname": "Intel::DOMAIN",
    "url": "Intel::URL",
    "email-src": "Intel::EMAIL",
    "md5": "Intel::FILE_HASH",
    "sha1": "Intel::FILE_HASH",
    "sha256": "Intel::FILE_HASH",
    "user-agent": "Intel::SOFTWARE",
}


def fetch(url: str, key: str, return_format: str) -> bytes:
    body = {"returnFormat": return_format, "to_ids": 1, "deleted": False}
    request = urllib.request.Request(
        url.rstrip("/") + "/attributes/restSearch",
        data=json.dumps(body).encode(),
        method="POST",
        headers={
            "Authorization": key,
            "Accept": "application/json",
            "Content-Type": "application/json",
        },
    )
    context = ssl.create_default_context(cafile=CA)
    with urllib.request.urlopen(request, context=context, timeout=120) as response:
        return response.read()


def attributes(raw: bytes) -> list[dict]:
    return json.loads(raw).get("response", {}).get("Attribute", [])


def zeek_intel(attrs: list[dict]) -> str:
    lines = ["#fields\tindicator\tindicator_type\tmeta.source\tmeta.desc"]
    for a in attrs:
        kind = ZEEK_TYPES.get(a.get("type"))
        if kind and "\t" not in a["value"]:
            desc = (a.get("comment") or "-").replace("\t", " ")
            lines.append(f"{a['value']}\t{kind}\tMISP e{a.get('event_id')}\t{desc}")
    return "\n".join(lines) + "\n"


def splunk_csv(attrs: list[dict]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["ioc", "type", "event_id", "category", "comment"])
    for a in attrs:
        row = [
            a["value"],
            a.get("type"),
            a.get("event_id"),
            a.get("category"),
            a.get("comment", ""),
        ]
        writer.writerow(row)
    return buffer.getvalue()


def atomic_write(path: Path, content: str, mode: int, uid: int = -1, gid: int = -1) -> None:
    path = Path(path)
    fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.chmod(tmp, mode)
        if uid != -1 or gid != -1:
            os.chown(tmp, uid, gid)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Exports MISP du laboratoire SOC")
    parser.add_argument("target", choices=["suricata", "zeek", "splunk"])
    parser.add_argument("--url", required=True)
    parser.add_argument("--key-file", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--mode", default="0644")
    parser.add_argument("--uid", type=int, default=-1)
    parser.add_argument("--gid", type=int, default=-1)
    args = parser.parse_args(argv)
    key = Path(args.key_file).read_text(encoding="utf-8").strip()
    try:
        if args.target == "suricata":
            content = fetch(args.url, key, "suricata").decode("utf-8")
        else:
            attrs = attributes(fetch(args.url, key, "json"))
            content = zeek_intel(attrs) if args.target == "zeek" else splunk_csv(attrs)
    except (OSError, ValueError) as exc:
        print(f"export {args.target} impossible, ancien fichier conservé : {exc}", file=sys.stderr)
        return 1
    atomic_write(Path(args.out), content, int(args.mode, 8), args.uid, args.gid)
    print(f"export {args.target} : {content.count(chr(10))} lignes écrites dans {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

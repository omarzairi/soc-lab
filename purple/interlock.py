"""Verrou de sécurité des attaques (cahier § 4.7).

Avant toute campagne, le lanceur exige :
  - une preuve d'isolement VÉRIFIÉE et récente (reports/isolation/latest.json,
    écrite par « lab verify isolation ») ;
  - un instantané préalable récent de toutes les VMs (.lab/snapshots/pre-attack.json,
    écrit par la CLI de l'hôte après « vagrant snapshot save »).
Pendant la campagne, le fichier .lab/attack.lock empêche « lab connect » de
rétablir le NAT. Tout doute = refus (fermé par défaut).
"""

from __future__ import annotations

import contextlib
import json
import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

MAX_ISOLATION_AGE = timedelta(minutes=15)
MAX_SNAPSHOT_AGE = timedelta(hours=12)
# Écart d'horloge toléré : une preuve « du futur » est refusée.
MAX_CLOCK_SKEW = timedelta(minutes=2)


class InterlockError(RuntimeError):
    """Une condition de sécurité n'est pas remplie : aucune attaque n'est lancée."""


def _read(path: Path) -> dict | None:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _parse(value: str | None) -> datetime | None:
    try:
        return datetime.strptime(value or "", "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        return None


def check(isolation_file: Path, snapshot_file: Path, now: datetime | None = None) -> dict:
    """Vérifie la preuve d'isolement et l'instantané ; renvoie la preuve à archiver."""
    now = now or datetime.now(UTC)
    proof = _read(isolation_file)
    if proof is None:
        raise InterlockError(
            "preuve d'isolement absente : lancer « lab isolate » puis « lab verify isolation »"
        )
    if proof.get("verified") is not True:
        failed = ", ".join(proof.get("failed", [])) or "?"
        raise InterlockError(f"isolement non vérifié (machines en échec : {failed})")
    stamp = _parse(proof.get("timestamp"))
    if stamp is not None and stamp - now > MAX_CLOCK_SKEW:
        raise InterlockError("preuve d'isolement datée du futur : horloges à vérifier (chrony)")
    if stamp is None or now - stamp > MAX_ISOLATION_AGE:
        raise InterlockError(
            "preuve d'isolement trop ancienne (plus de 15 min) : relancer « lab verify isolation »"
        )
    snapshot = _read(snapshot_file)
    created = _parse((snapshot or {}).get("created"))
    if created is None or now - created > MAX_SNAPSHOT_AGE:
        raise InterlockError(
            "aucun instantané préalable récent : utiliser « lab attack », qui le prend"
        )
    return {
        "isolation_verified": True,
        "isolation_timestamp": proof["timestamp"],
        "snapshot": snapshot.get("name", "pre-attack"),
        "snapshot_created": snapshot["created"],
    }


@contextlib.contextmanager
def attack_lock(path: Path) -> Iterator[None]:
    """Crée le verrou de campagne et le retire TOUJOURS, même en cas d'erreur."""
    path = Path(path)
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    except FileExistsError as exc:
        raise InterlockError(f"une campagne d'attaque est déjà en cours ({path})") from exc
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(f"campagne démarrée le {datetime.now(UTC).isoformat()}\n")
    try:
        yield
    finally:
        path.unlink(missing_ok=True)

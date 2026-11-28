"""Boucle de campagne : isolement revérifié AVANT CHAQUE scénario.

L'isolement n'est pas persistant (une VM redémarrée revient connectée) : une
campagne longue revérifie donc l'état réel avant chaque scénario et s'arrête
dès qu'il n'est plus prouvé. Une erreur dans un scénario (Splunk injoignable…)
est consignée et n'empêche pas les suivants ; les résultats déjà obtenus sont
toujours conservés.
"""

from __future__ import annotations

from collections.abc import Callable

from purple.interlock import InterlockError


def run_campaign(
    plan: list[dict], run_one: Callable[[dict], dict], reverify: Callable[[], None]
) -> tuple[list[dict], str | None]:
    """Renvoie (résultats des scénarios joués, raison d'arrêt ou None)."""
    outcomes: list[dict] = []
    for scenario in plan:
        try:
            reverify()
        except InterlockError as exc:
            return outcomes, f"campagne arrêtée avant {scenario['id']} : {exc}"
        try:
            outcomes.append(run_one(scenario))
        except Exception as exc:  # noqa: BLE001 - consigné au registre, campagne poursuivie
            outcomes.append(
                {
                    "id": scenario["id"],
                    "name": scenario.get("name", ""),
                    "techniques": scenario.get("techniques", []),
                    "commands": [],
                    "start": "",
                    "results": [],
                    "false_positives": [],
                    "error": str(exc),
                }
            )
    return outcomes, None

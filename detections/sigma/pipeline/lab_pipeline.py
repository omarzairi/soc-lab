"""Pipeline pySigma du laboratoire : règles Sigma Linux (auditd) → nos données.

Le module Splunk de pySigma ne fournit de pipelines que pour Windows/Sysmon.
Dans notre SOC, les événements d'audit Linux arrivent dans Splunk par Wazuh :
index hids_wazuh, sourcetype wazuh:alerts, champs décodés sous data.audit.*.
Ce pipeline fait exactement cette traduction, et rien d'autre :
  1. toute règle « product: linux, service: auditd » est restreinte à
     index=hids_wazuh sourcetype=wazuh:alerts ;
  2. chaque champ Sigma d'auditd est renommé en champ Wazuh.
"""

from __future__ import annotations

from sigma.processing.conditions import LogsourceCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import AddConditionTransformation, FieldMappingTransformation

# Champs Sigma (journal auditd) → champs du décodeur d'audit de Wazuh.
AUDITD_FIELDS = {
    "type": "data.audit.type",
    "key": "data.audit.key",
    "exe": "data.audit.exe",
    "comm": "data.audit.command",
    "syscall": "data.audit.syscall",
    "name": "data.audit.file.name",
    "uid": "data.audit.uid",
    "auid": "data.audit.auid",
    "a0": "data.audit.execve.a0",
    "a1": "data.audit.execve.a1",
    "a2": "data.audit.execve.a2",
    "a3": "data.audit.execve.a3",
}


def lab_pipeline() -> ProcessingPipeline:
    def auditd() -> list[LogsourceCondition]:
        # Une condition par étape : pySigma rattache chaque condition à SON étape.
        return [LogsourceCondition(product="linux", service="auditd")]

    return ProcessingPipeline(
        name="Laboratoire SOC : auditd via Wazuh",
        priority=20,
        items=[
            ProcessingItem(
                identifier="lab_auditd_index",
                transformation=AddConditionTransformation(
                    {"index": "hids_wazuh", "sourcetype": "wazuh:alerts"}
                ),
                rule_conditions=auditd(),
            ),
            ProcessingItem(
                identifier="lab_auditd_fields",
                transformation=FieldMappingTransformation(AUDITD_FIELDS),
                rule_conditions=auditd(),
            ),
        ],
    )

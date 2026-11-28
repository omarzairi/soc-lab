# Sigma — détections portables (lot 8)

[Sigma](https://sigmahq.io) décrit une détection **indépendamment du SIEM** ;
un convertisseur la traduit en SPL, KQL, etc. Cinq détections hôte du
laboratoire sont écrites en Sigma (`detections/sigma/rules/`), adaptées de
règles SigmaHQ quand elles existent : lecture de `/etc/shadow`, bit setuid,
table cron modifiée, shell inversé, outil téléchargé dans `/tmp`.

## Le pipeline maison (`detections/sigma/pipeline/lab_pipeline.py`)

Le module Splunk de pySigma ne sait traduire que les journaux Windows/Sysmon.
Nos journaux d'audit Linux arrivent dans Splunk **par Wazuh** : le pipeline
ajoute `index=hids_wazuh sourcetype=wazuh:alerts` et renomme chaque champ
auditd (`key`, `exe`, `name`, `a0`…) en champ Wazuh (`data.audit.key`…).

```text
Sigma : type=PATH, name=/etc/shadow, exe pas un outil d'authentification
SPL   : index="hids_wazuh" sourcetype="wazuh:alerts" data.audit.type="PATH"
        data.audit.file.name="/etc/shadow" NOT (data.audit.exe IN ("*/passwd", …))
```

`python detections/sigma/convert.py` régénère `detections/sigma/spl/` ; la CI
(`check.sh`) échoue si une règle a changé sans que son SPL soit régénéré.
Versions épinglées : pySigma 2.1.2, backend Splunk 3.0.1, sigma-cli 4.0.1.

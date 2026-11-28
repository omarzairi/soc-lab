#!/usr/bin/env bash
# =============================================================================
# bootstrap.sh : amorçage du contrôleur (lancé par Vagrant, en root)
# =============================================================================
# Installe un environnement Ansible ÉPINGLÉ et isolé (virtualenv Python)
# plutôt que le paquet Ansible de la distribution ou l'installateur de Vagrant
# (« ansible_local »), qui installent des versions non maîtrisées.
# Rejouable : chaque étape vérifie d'abord si elle est déjà faite.
# =============================================================================
set -euo pipefail

REPO=/vagrant
LAB=/opt/lab
export DEBIAN_FRONTEND=noninteractive

echo "[1/5] Paquets système (venv Python, git, shellcheck)"
apt-get update -q
apt-get install -y -q python3-venv git shellcheck

echo "[2/5] Environnement Python épinglé dans $LAB/venv"
[[ -x "$LAB/venv/bin/python" ]] || python3 -m venv "$LAB/venv"
"$LAB/venv/bin/pip" install --quiet --require-virtualenv -r "$REPO/scripts/controller/requirements.txt"

echo "[3/5] Collections Ansible épinglées dans $LAB/collections"
"$LAB/venv/bin/ansible-galaxy" collection install --upgrade -r "$REPO/ansible/requirements.yml" -p "$LAB/collections"

echo "[4/5] Commande lab-run et clé SSH du laboratoire"
# Copie (et non lien) : le dossier partagé ne conserve pas les droits d'exécution.
install -D -m 0755 "$REPO/scripts/controller/lab-run" "$LAB/bin/lab-run"
# OpenSSH refuse une clé privée lisible par d'autres : copie en mode 0600.
install -m 0600 -o vagrant -g vagrant "$REPO/.lab/ssh/id_ed25519" /home/vagrant/.ssh/lab_ed25519

echo "[5/5] Réglages de l'utilisateur vagrant"
# git refuse par défaut un dépôt appartenant à un autre utilisateur
# (cas du dossier partagé /vagrant).
sudo -u vagrant git config --global --add safe.directory "$REPO" 2>/dev/null || true
grep -q '/opt/lab/bin' /home/vagrant/.profile || echo 'export PATH="/opt/lab/bin:/opt/lab/venv/bin:$PATH"' >> /home/vagrant/.profile

"$LAB/venv/bin/ansible" --version | head -1
echo "Contrôleur prêt."

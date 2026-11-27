# Plan 1 — Platform Foundation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A clean clone + `lab init` + `lab up` builds the lab's VMs from a local, checksummed artifact store, provisions them from a controller VM, and `lab verify` proves networks, traffic mirroring, time sync, firewalling and isolation (cahier lot 1, design milestones M0–M1).

**Architecture:** Host CLI (`lab.ps1`/`lab.cmd` on Windows, `lab.sh` on Linux) → Vagrant (VMs from a local box catalog) → controller VM running pinned Ansible over the `admin` network. `config/lab.yml` is the single source of truth, read by the Vagrantfile (Ruby) and by a Python library (`tools/labconfig`) that feeds the Ansible dynamic inventory with per-host computed data (firewall rules, hosts entries).

**Tech Stack:** Vagrant 2.4.9 + vagrant-vmware-desktop 3.0.5 + Vagrant VMware Utility 1.0.24 (VirtualBox 7.2 secondary), VMware Workstation 17.6.1, Ubuntu 24.04 (Bento 202510.26.0), Kali rolling 2026.2.0, ansible-core 2.21.x, Python 3.12, PowerShell 5.1, Bash, nftables, chrony.

**Spec:** `docs/superpowers/specs/2026-11-27-soc-lab-design.md` (approved 2026-11-27).

### Plan series

| Plan | Scope (design milestones) | Written |
|---|---|---|
| **1 — Platform foundation** | M0–M1 | this document |
| 2 — Network & host detection | M2–M3: target (Apache/DVWA/SSH), Kali tooling, Suricata, Zeek, Wazuh, auditd | after Plan 1 lands |
| 3 — SIEM & dashboards | M4–M5: lab PKI (`lab_pki`), Infinity spike, Splunk, UFs, TA, `soc_lab` app, Grafana, `lab creds` | after Plan 2 |
| 4 — Validation & CI | M6–M7: purple runner, S1–S5, register, Navigator, CI detections | after Plan 3 |
| 5 — Response | M8: IRIS, `soc-responder`, containment | after Plan 4 (cut line) |
| 6 — Deception & CTI | M9–M10 (+ M11 polish) | after Plan 5 |

## Global Constraints

- **Comments and docs in French**; identifiers (variables, roles, files) in English.
- **Everything large on D:** artifact store default `D:\lab-store`, `VAGRANT_HOME=D:\vagrant.d`; never default to C: for these.
- IP plan, verbatim from design §5.1–5.2:
  - `monitored` 192.168.10.0/24, no host adapter;
  - `socmgmt` 192.168.20.0/24, host .1;
  - `admin` 192.168.99.0/24, host .1.

  | VM | monitored | socmgmt | admin |
  |---|---|---|---|
  | kali | .10 | — | .210 |
  | target | .20 | .20 | .120 |
  | sensor | capture, no IP | .11 | .111 |
  | wazuh | — | .10 | .110 |
  | splunk | — | .30 | .130 |
  | grafana | — | .40 | .140 |
  | controller | — | .5 | .5 |
  | decoy | .30 | .21 | .121 |
  | soar | — | .50 | .150 |
  | misp | — | .60 | .160 |
- NIC 1 is always the Vagrant NAT NIC. `admin` and `socmgmt` are Vagrant-configured host-only networks. `monitored` NICs (and the sensor capture NIC) are LAN segments (VMware `pvn`) / internal networks (VirtualBox `intnet`), configured by Ansible, never by Vagrant.
- Pinned: ansible-core `>=2.21,<2.22`; boxes and Splunk packages exactly as in `config/artifacts.tsv`, software versions as in `config/versions.yml` (Task 2).
- Lab time zone: **UTC** on every VM (correlation and detection delay are computed across hosts).
- Only the controller mounts the repo (`/vagrant`) and the store (`/lab-store`, read-only); every other VM has synced folders disabled (Kali must never see secrets).
- Secrets never enter Git: `.lab/` (SSH key, vault password, local state) is gitignored.
- Conventional commits, one concern per commit, no `Co-Authored-By` trailer.
- LF line endings for everything executed in Linux; CRLF only for `*.ps1`/`*.cmd`.

## Review Focus

1. **Re-running `lab init` on an initialized checkout** → must keep the existing SSH key and vault password (regenerating them locks Ansible out of every VM). Test in Task 4.
2. **Interrupted or corrupted box download** → `lab store verify` reports the file as bad and exits non-zero; `lab up` refuses to start with a clear message instead of a Vagrant stack trace. Test in Task 3.
3. **Artifact store at a path with spaces or another drive** (e.g. `E:\Lab Store`) → the generated box catalog must contain a valid `file:///E:/Lab%20Store/...` URL and `vagrant box add` must accept it. Test in Task 3.
4. **Checkout with `core.autocrlf=true`** (default Git for Windows) → shell scripts, YAML, Python and templates still reach the VMs with LF. Test in Task 1 (`scripts/ci/check-eol.sh`, run in CI).
5. **Isolation check while a VM is halted/unreachable** → must fail closed (non-zero exit, "not verified"), never report "isolated". Test in Task 13.

---

### Task 0: Prepare the dev host (one-off, documented)

**Files:**
- Create: `docs/fr/installation-hote.md`

**Interfaces:**
- Produces: host with `vagrant` 2.4.9, plugin `vagrant-vmware-desktop` 3.0.5, service "Vagrant VMware Utility" 1.0.24 running, user env vars `VAGRANT_HOME=D:\vagrant.d`, `LAB_STORE=D:\lab-store`.

- [ ] **Step 1:** Install Vagrant to `D:\Tools\Vagrant` (`winget install --id Hashicorp.Vagrant --version 2.4.9 --location D:\Tools\Vagrant`; if winget ignores `--location`, download the MSI to `D:\lab-store\installers\` and run `msiexec /i <msi> VAGRANTAPPDIR="D:\Tools\Vagrant\"`). The user accepts the UAC prompt.
- [ ] **Step 2:** Install Vagrant VMware Utility 1.0.24 from its MSI (downloaded to `D:\lab-store\installers\`).
- [ ] **Step 3:** Set the user env vars `VAGRANT_HOME=D:\vagrant.d` and `LAB_STORE=D:\lab-store`, then `vagrant plugin install vagrant-vmware-desktop --plugin-version 3.0.5`.
- [ ] **Step 4: Verify.** Run `vagrant --version; vagrant plugin list; Get-Service vagrant-vmware-utility`. Expected: `Vagrant 2.4.9`, `vagrant-vmware-desktop (3.0.5, global)`, Status `Running`. The plugin is installed under `D:\vagrant.d`.
- [ ] **Step 5:** Write `docs/fr/installation-hote.md` (FR): prerequisites per host OS (Windows/VMware, Windows/VirtualBox, Linux/VirtualBox recommended), the 26H1 `.reg` workaround reference, "quit Docker Desktop during lab use", why everything lives on D:.
- [ ] **Step 6: Commit** `docs(install): document host prerequisites`

### Task 1: Repository hygiene

**Files:**
- Create: `.gitattributes`, `.gitignore`, `.editorconfig`, `.yamllint.yml`, `.ansible-lint`, `pyproject.toml`, `scripts/ci/check-eol.sh`, `README.md` (FR skeleton: purpose, quick start `lab init → lab store fetch → lab up → lab verify`, links to docs)

**Interfaces:**
- Produces: `scripts/ci/check-eol.sh` (exit 1 and list files if any tracked text file other than `*.ps1|*.cmd` contains CR); `pyproject.toml` with `[tool.ruff]` (py312, line 100) and `[tool.pytest.ini_options] testpaths=["tests"]`.

- [ ] **Step 1:** Write `.gitattributes`: `* text=auto eol=lf`; `*.ps1 text eol=crlf`; `*.cmd text eol=crlf`; `*.pdf *.box *.deb *.pcap *.png binary`.
- [ ] **Step 2:** Write `.gitignore`: `.lab/`, `.vagrant/`, `reports/`, `__pycache__/`, `.venv/`, `*.retry`, `*.box`, `*.deb`.
- [ ] **Step 3:** Write `scripts/ci/check-eol.sh` (`git ls-files --eol` → fail on `w/crlf` or `i/crlf` outside the CRLF allow-list).
- [ ] **Step 4:** Renormalize with `git add --renormalize .`, then run `bash scripts/ci/check-eol.sh`. Expected: exit 0. Then `printf 'a\r\n' > t.sh && git add t.sh && bash scripts/ci/check-eol.sh` must exit 1 listing `t.sh` (remove `t.sh` afterwards).
- [ ] **Step 5: Commit** `chore(repo): add line-ending policy, ignores and lint configs`

### Task 2: Single source of truth — `config/lab.yml`, `config/artifacts.tsv`, `config/versions.yml`

**Files:**
- Create: `config/lab.yml`, `config/artifacts.tsv`, `config/versions.yml`

**Interfaces:**
- Produces (schema consumed by Tasks 3, 5, 7):
  - `lab.yml` top-level keys:
    - `networks.<name>.{cidr, host_ip?, kind: hostonly|segment}`;
    - `lots.{response, deception, cti}: bool` (all `false` initially; baseline always on);
    - `profiles.<lite|standard|full>.<vm>: {cpus, memory_mb}`;
    - `vms.<name>: {box: ubuntu|kali, lot: platform|nids|hids|siem|dashboards|response|deception|cti, groups: [..], nics: {admin: ip, socmgmt?: ip, monitored?: ip|capture}}`;
    - `flows: [{id, from, to, proto: tcp|udp|icmp|any, ports: [int]|any, net, lot}]`, where `from`/`to` are a VM name, a group name, `all`, or `host`.
  - `artifacts.tsv`: the **only** list of downloadable artifacts, readable without Python by PowerShell (`Import-Csv -Delimiter "`t"`), Bash (`IFS=$'\t' read`) and Ruby (`CSV`).
    - Lines starting with `#` are FR comments.
    - Columns: `key  kind(box|package)  name  version  provider  relpath  algo(sha256|sha512)  checksum  url`.
    - Keys: `ubuntu-vmware`, `ubuntu-virtualbox`, `kali-vmware`, `kali-virtualbox`, `splunk-enterprise`, `splunk-forwarder`.
    - Box names are local catalog names: `lab/ubuntu-24.04` (version 202510.26.0, source bento) and `lab/kali-rolling` (version 2026.2.0, source kalilinux). `relpath` is relative to the store root, e.g. `boxes/bento-ubuntu-24.04/202510.26.0/vmware_desktop-amd64.box`, `packages/splunk/splunk-10.6.2.5-b07ce3b48d58-linux-amd64.deb`.
  - `versions.yml`: software pins only: `software.{wazuh: "4.14.11", suricata_ppa: "ppa:oisf/suricata-8.0", zeek_package: "zeek-8.0", grafana: "13.3.2", infinity: "4.1.8", iris: "v2.4.29", cowrie: "3.1.8", ansible_core: ">=2.21,<2.22"}`.

- [ ] **Step 1:** Write `config/artifacts.tsv`. Kali SHA-256 values are the vendor checksums:
  - `vmware_desktop`: `ee631b9fd3216558dbe2255b94e785e13ba07f8461f72f872067e16e9e6d2613`
  - `virtualbox`: `503366b477184fcfcbb3888f7e887d267d3b588dd697053ba99a3e9527370626`

  Bento SHA-256 values come from `D:\lab-store\boxes\SHA256SUMS.computed`; Bento publishes none, so add a FR comment line "calculé au premier téléchargement (TOFU)". Splunk 10.6.2.5 build `b07ce3b48d58` SHA-512 values:
  - enterprise: `d51b1e37424f6fa792be950e6bc30c86709610f71268a788e6e685e30a9b6f6062f97afe100a87c8e2b24fe3552e1f9d86204ad6472c6f507217ab855913aa78`
  - forwarder: `da5ca731a3a3443a95e5ccfdbbcebba35e00c2e2633877178b00f80467506b81f525d425c79192160fbea3658fad0e70043aede66f70ef9aa4fe8ea557489310`

  Then write `config/versions.yml`.
- [ ] **Step 2:** Write `config/lab.yml` with all 10 VMs and the IPs from Global Constraints.
  - Groups:
    - `controller`
    - `attackers` (kali)
    - `monitored_hosts` (target, decoy)
    - `sensors` (sensor)
    - `wazuh_manager`
    - `wazuh_agents` (target, decoy)
    - `splunk`
    - `forwarders` (sensor, wazuh, decoy)
    - `grafana`
    - `soar`
    - `misp`
  - Lots: decoy→`deception`, soar→`response`, misp→`cti`.
  - Profiles: `full` = design §5.2 full column; `lite` = lite column (baseline total ≤ 10 GB); `standard` = full sizes with extension VMs at full size.
  - Flows: design §5.3 (both tables) plus:
    - `{id: monitored-services, from: kali, to: target, proto: any, ports: any, net: monitored, lot: platform}`
    - `{id: honeypot, from: kali, to: decoy, proto: tcp, ports: [22, 23], net: monitored, lot: deception}`
    - `{id: icmp-admin, from: controller, to: all, proto: icmp, ports: any, net: admin, lot: platform}`
  - Every section gets a FR comment explaining its role.
- [ ] **Step 3: Verify.** Run `wsl python3 -c "import yaml; [yaml.safe_load(open(f)) for f in ('config/lab.yml','config/versions.yml')]"` and `powershell -c "Import-Csv config/artifacts.tsv -Delimiter \"`t\" -Header k | Measure-Object"`. Expected: no error. Full validation comes in Task 7.
- [ ] **Step 4: Commit** `feat(config): add lab topology, artifact list and pinned versions`

### Task 3: Artifact store commands (`lab store …`)

**Files:**
- Create: `lab.ps1`, `lab.cmd`, `lab.sh`, `scripts/host/Store.psm1`, `scripts/host/store.sh`

**Interfaces:**
- Consumes: `config/artifacts.tsv` (Task 2).
- Produces:
  - `lab store fetch` (download missing/invalid files with resume, verify, then write catalogs);
  - `lab store verify` (exit 0 only if every pinned file exists and matches its checksum, otherwise list the bad files and exit 1);
  - `lab store export <dir>` / `lab store import <dir>` (copy + verify + rewrite catalogs);
  - catalogs at `<store>/catalog/<lab-ubuntu-24.04|lab-kali-rolling>.json` in Vagrant box-metadata format: `{"name": <name>, "versions":[{"version", "providers":[{"name", "architecture":"amd64", "default_architecture":true, "url":"file:///<abs path, forward slashes, %20-encoded>", "checksum_type":"sha256", "checksum"}]}]}`.
  - Store root = `$env:LAB_STORE`, else `D:\lab-store` (Windows) / `$LAB_STORE`, else `~/lab-store` (Linux).
  - `lab.cmd` = `powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0lab.ps1" %*`.
  - All commands accept `--artifacts <tsv>` (default `config/artifacts.tsv`) so tests can point at a fixture.

- [ ] **Step 1:** Write the checks first, as the verification script `scripts/host/test-store.ps1`. It builds a temp store under `$env:TEMP\lab store test\` (path with a space) holding a 1 KB fake box listed in a temp artifacts TSV, then asserts:
  - (a) `verify` exits 0;
  - (b) after truncating the file, `verify` exits 1 and names it;
  - (c) the catalog URL equals `file:///` + the path with `/` separators and `%20` for spaces;
  - (d) `vagrant box add --dry-run` is not available, so instead `[System.Uri]::new(<url>).LocalPath` round-trips to the real path.
- [ ] **Step 2:** Run `powershell -File scripts/host/test-store.ps1`. Expected: FAIL (module missing).
- [ ] **Step 3:** Implement `Store.psm1` with `Get-LabStoreRoot`, `Test-LabArtifact -Path -Algorithm -Expected`, `Invoke-LabStoreFetch`, `Invoke-LabStoreVerify`, `Export-LabStore`, `Import-LabStore`, `Write-LabBoxCatalog`. Downloads use `Start-BitsTransfer` (resumable), falling back to `Invoke-WebRequest`. Hashing uses `Get-FileHash`. Then wire `lab.ps1 store <sub>` and write the Bash equivalent in `store.sh` (`curl -C -`, `sha256sum`/`sha512sum`).
- [ ] **Step 4:** Run `powershell -File scripts/host/test-store.ps1`. Expected: PASS. Then `.\lab.cmd store verify` against the real store (after the background download finishes) and `.\lab.cmd store fetch`. Expected: boxes OK, Splunk packages downloaded and verified, catalogs written.
- [ ] **Step 5: Commit** `feat(cli): add pinned artifact store with checksum verification`

### Task 4: Host CLI core (`lab init`, lifecycle commands)

**Files:**
- Create: `scripts/host/Lab.psm1`, `scripts/host/lab-core.sh`, `scripts/host/test-init.ps1`
- Modify: `lab.ps1`, `lab.sh`

**Interfaces:**
- Consumes: Store module (Task 3).
- Produces:
  - commands `init`, `up [--profile lite|standard|full] [--only a,b]`, `halt`, `destroy`, `status`, `ssh <vm>`, `run <playbook> [ansible args]`, `run --adhoc <pattern> <command>`, `test`, `snapshot <name>`, `restore <name>`;
  - local state in `.lab/`: `ssh/id_ed25519{,.pub}`, `ssh/known_hosts`, `profile`, `provider`, `active-vms` (comma list);
  - `run` and `test` forward their arguments over SSH to the controller's `lab-run` (Task 6): `ssh -i .lab/ssh/id_ed25519 -o UserKnownHostsFile=.lab/ssh/known_hosts -o StrictHostKeyChecking=accept-new vagrant@192.168.99.5 /opt/lab/bin/lab-run <args>`, where `test` sends `--test`.
  - `up` refuses to start when `store verify` fails, printing the FR message "magasin d'artefacts incomplet : lancez « lab store fetch »".

- [ ] **Step 1:** Write `test-init.ps1`. Run `init` twice in a temp copy of the repo and assert:
  - the SHA-256 of `.lab/ssh/id_ed25519` is unchanged after the second run;
  - the exit code is 0;
  - `.lab/provider` contains `vmware_desktop` when the Utility service exists;
  - with `LAB_STORE` pointing at an empty temp dir, `up` exits non-zero with the "magasin d'artefacts incomplet" message without calling Vagrant.
- [ ] **Step 2:** Run it. Expected: FAIL.
- [ ] **Step 3:** Implement `init`:
  - prerequisite checks with FR messages and exact fix commands: Vagrant 2.4.x, plugin, Utility service, VMware version (warn ≥ 26H1 → workaround doc), Hyper-V/Docker running (warning), `VAGRANT_HOME` and `LAB_STORE` not on C: (error unless `--allow-c`);
  - subnet collision: `Get-NetRoute`/`ip route` shows 192.168.10/20/99 on a non-VMware adapter → error;
  - `ssh-keygen -t ed25519 -N "" -f .lab/ssh/id_ed25519` **only if absent**;
  - provider detection (VMware preferred).

  `up` refuses when `store verify` fails. It writes `.lab/profile` and `.lab/active-vms`, sets `LAB_PROFILE`, `LAB_ONLY` and `VAGRANT_DEFAULT_PROVIDER`, then runs `vagrant up`. Lifecycle commands are thin `vagrant` passthroughs with the same env. `snapshot`/`restore` loop `vagrant snapshot save|restore <vm> <name>` over the active VMs.
- [ ] **Step 4:** Run `test-init.ps1`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(cli): add lab init with idempotent key generation and lifecycle commands`

### Task 5: Vagrantfile

**Files:**
- Create: `Vagrantfile`, `vagrant/lab_config.rb`, `vagrant/provider_vmware.rb`, `vagrant/provider_virtualbox.rb`

**Interfaces:**
- Consumes: `config/lab.yml`, `config/artifacts.tsv` (box name + version), `<store>/catalog/*.json`, `.lab/ssh/id_ed25519.pub`, env `LAB_PROFILE` (default `lite`), `LAB_ONLY`, `LAB_STORE`.
- Produces: VMs named exactly as `lab.yml` keys, hostnames = names, controller defined **last**.
  - Deterministic MACs for segment NICs:
    - VMware: `00:50:56:3a:10:<hex(last octet)>`; sensor capture NIC `00:50:56:3a:10:fe`.
    - VirtualBox: `0800273a10<hex>`, capture `0800273a10fe`.
  - Per-VM provisioner `install-lab-key` (inline shell, appends the pubkey to `~vagrant/.ssh/authorized_keys` if absent).
  - Controller provisioner `bootstrap` (runs `/vagrant/scripts/controller/bootstrap.sh`).

- [ ] **Step 1:** Implement `lab_config.rb` (`LabConfig.load(root) → {vms:, profile:, store:}`; filters by `LAB_ONLY` and enabled lots; orders controller last).
- [ ] **Step 2:** Implement the Vagrantfile.
  - Per VM:
    - `box` = catalog name, `box_url` = `file:///…/catalog/<box>.json`, `box_version` pinned, `box_check_update = false`;
    - `private_network` for `admin` and `socmgmt` (static IPs);
    - synced folders disabled except on the controller (`/vagrant` and `/lab-store` read-only);
    - CPUs/RAM from the profile.
  - VMware provider block (`provider_vmware.rb`): for each segment NIC at index *n* = (number of declared networks + 1), set `ethernet{n}.present=TRUE`, `connectionType="pvn"`, `pvnID="52 4c 41 42 00 00 00 10-00 00 00 00 00 00 00 01"` (one constant ID for `monitored`), `virtualDev="vmxnet3"`, `addressType="static"`, `address=<MAC>`; the capture NIC is the same plus nothing else (promiscuous is a guest setting on VMware).
  - VirtualBox block: `private_network … virtualbox__intnet: "lab-monitored", auto_config: false, mac: <MAC>`; for the capture NIC, `customize ["modifyvm", :id, "--nic-promisc<n>", "allow-all"]`.
- [ ] **Step 3: Verify.** Run `$env:LAB_PROFILE="lite"; vagrant validate; vagrant status`. Expected: "Vagrantfile validated successfully" and 7 baseline VMs listed `not created` (extension VMs absent because their lots are `false`). Then `$env:LAB_ONLY="controller,kali"; vagrant status` lists only those 2.
- [ ] **Step 4: Commit** `feat(vagrant): define lab VMs from lab.yml with segment NICs per provider`

### Task 6: Controller bootstrap and Ansible skeleton

**Files:**
- Create: `scripts/controller/bootstrap.sh`, `scripts/controller/lab-run`, `scripts/controller/requirements.txt`, `ansible/ansible.cfg`, `ansible/requirements.yml`, `ansible/playbooks/ping.yml`, `scripts/ci/check.sh`

**Interfaces:**
- Produces:
  - `/opt/lab/venv`: ansible-core 2.21.x, ansible-lint, yamllint, pytest, ruff, PyYAML, all pinned in `requirements.txt`;
  - `/opt/lab/bin/lab-run` with three modes; all export `ANSIBLE_CONFIG=/vagrant/ansible/ansible.cfg` and run from `/vagrant/ansible`:
    - `lab-run <playbook> [args]` → `ansible-playbook playbooks/<playbook>` with `--vault-password-file /vagrant/.lab/vault-pass` and `--limit` from `/vagrant/.lab/active-vms`;
    - `lab-run --adhoc <pattern> <command>` → `ansible <pattern> -m ansible.builtin.command -a <command>`, with the same limit;
    - `lab-run --test` → `bash /vagrant/scripts/ci/check.sh`;
  - `~vagrant/.ssh/lab_ed25519` (0600 copy);
  - `/vagrant/.lab/vault-pass` (32 random bytes base64, created only if absent);
  - `ansible/inventory/group_vars/all/vault.yml` (encrypted, created only if absent);
  - `scripts/ci/check.sh`: runs, in order, eol check → yamllint → ansible-lint → ruff → pytest; the same script runs in CI.
- [ ] **Step 1:** Write `bootstrap.sh` (`set -euo pipefail`, FR comments, idempotent). Pin collections in `requirements.yml`: `community.general`, `ansible.posix`, `community.crypto`, each at the latest release supporting ansible-core 2.21 at implementation time, recorded with exact versions.
- [ ] **Step 2: Verify.** Run `.\lab.cmd up --only controller`, then `.\lab.cmd ssh controller -c "/opt/lab/venv/bin/ansible --version"`. Expected: `ansible [core 2.21.x]`, `config file = /vagrant/ansible/ansible.cfg`. Re-running `vagrant provision controller` changes nothing (same vault-pass checksum).
- [ ] **Step 3: Commit** `feat(controller): bootstrap pinned Ansible environment and lab-run wrapper`

### Task 7: `labconfig` library and dynamic inventory

**Files:**
- Create: `tools/labconfig/__init__.py`, `tools/labconfig/model.py`, `tools/labconfig/firewall.py`, `ansible/inventory/lab_inventory.py`, `tests/unit/test_labconfig.py`, `tests/unit/test_firewall.py`, `tests/unit/test_inventory.py`, `tests/fixtures/lab_minimal.yml`

**Interfaces:**
- Produces:
  - `load(config_dir: Path, profile: str = "lite") -> LabConfig`
  - `LabConfig.vms: dict[str, VM]`, `LabConfig.networks: dict[str, Network]`, `LabConfig.lots: dict[str, bool]`
  - `VM(name: str, box: str, lot: str, groups: list[str], nics: dict[str, str], cpus: int, memory_mb: int)`
  - `validate(cfg: LabConfig) -> list[str]` (FR error messages; empty = valid)
  - `enabled_vms(cfg) -> list[VM]`
  - `hosts_entries(cfg) -> list[tuple[str, list[str]]]`: one line per IP; the socmgmt IP gets `<vm> <vm>.socmgmt`; the monitored IP gets `<vm>.monitored`, plus `<vm>` when the VM has no socmgmt IP; the admin IP gets `<vm>.admin`
  - `firewall_rules(cfg, vm_name) -> list[Rule]`, `Rule = {"net": str, "saddr": str, "proto": str, "ports": list[int] | None, "flow": str}`; `saddr` is a single IP or a CIDR; only flows whose lot is enabled and whose `to` matches the VM
  - `load_artifacts(path: Path) -> dict[str, Artifact]`, `Artifact(key, kind, name, version, provider, relpath, algo, checksum, url)`; skips `#` lines.
  - Inventory `--list` JSON: groups from `vm.groups` (enabled VMs only); hostvars `ansible_host` (admin IP), `lab_nics`, `lab_firewall_rules`, `lab_segment_macs` (`{"monitored"|"capture": mac}` for the current provider from `/vagrant/.lab/provider`); `all.vars.lab_hosts_entries`, `all.vars.lab_networks`, `all.vars.lab_artifacts` (key → `{relpath, algo, checksum}`, consumed by the Splunk roles in Plan 3).

- [ ] **Step 1: Write failing tests.**
  - `test_validate_rejects_duplicate_ip` (two VMs with socmgmt .30 → an error mentioning both names)
  - `test_validate_rejects_ip_outside_cidr` (monitored `192.168.20.5` → error)
  - `test_validate_real_config_is_clean`: `validate(load(Path("config")))` → `[]`
  - `test_disabled_lot_vm_excluded`: decoy absent while `lots.deception` is false
  - `test_firewall_ssh_admin_from_controller`: kali rules contain `{"net":"admin","saddr":"192.168.99.5","proto":"tcp","ports":[22],"flow":"ssh-admin"}`
  - `test_firewall_host_alias`: splunk rule for analyst-splunk has `saddr` `192.168.20.1`, port 8000
  - `test_firewall_group_expansion`: splunk has 9997 rules for sensor (.11) and wazuh (.10) on socmgmt, and none for decoy while deception is off
  - `test_hosts_entries_kali_has_bare_name_on_monitored`
  - `test_inventory_list_groups_and_hostvars`: run the script as a subprocess with `LAB_CONFIG_DIR=tests/fixtures`; assert group `sensors` → `["sensor"]` and `ansible_host == "192.168.99.111"`
  - `test_load_artifacts_skips_comments`: the real `config/artifacts.tsv` yields the 6 keys of Task 2, and `splunk-enterprise` has `algo == "sha512"`
- [ ] **Step 2:** Run `lab test`. Expected: FAIL (ImportError).
- [ ] **Step 3:** Implement the modules (stdlib `ipaddress` + PyYAML only).
- [ ] **Step 4:** Run `lab test`. Expected: all pass. Then `lab run ping.yml`. Expected: `controller | SUCCESS` (only the controller is up).
- [ ] **Step 5: Commit** `feat(inventory): compute hosts and firewall rules from lab.yml`

### Task 8: Spike — LAN segment + promiscuous capture on the VMware Windows host

**Files:**
- Create: `docs/fr/decisions/ADR-001-segment-surveille.md`

- [ ] **Step 1:** Run `.\lab.cmd up --only kali,target,sensor,controller`. In the VMware UI, confirm that kali/target/sensor show a NIC on a LAN segment and that the host has **no** adapter in 192.168.10.0/24 (`Get-NetIPAddress | ? IPAddress -like '192.168.10.*'` is empty).
- [ ] **Step 2:** Set temporary IPs by hand (`ip addr add 192.168.10.10/24 dev <nic>` on kali, `.20` on target); on the sensor, `ip link set <capture> promisc on up`.
- [ ] **Step 3:** Run `sudo tcpdump -ni <capture> icmp` on the sensor while kali runs `ping -c5 192.168.10.20`. **Pass criterion:** the sensor prints the 5 echo requests and 5 replies between .10 and .20.
- [ ] **Step 4:** If it fails, switch to the fallback: a custom vmnet without host adapter (`connectionType="custom"`, `vnet="vmnet10"`, created by `lab init` via `vnetlib64.exe -- add vnet vmnet10`, `set vnet vmnet10 addr 192.168.10.0`, `remove adapter vmnet10`). Repeat Step 3.
- [ ] **Step 5:** Record the result, the commands and the chosen option in `ADR-001` (FR). `lab destroy` the spike VMs.
- [ ] **Step 6: Commit** `docs(adr): record monitored segment and capture validation`

### Task 9: Roles `common` and `lab_network`

**Files:**
- Create: `ansible/roles/common/{tasks/main.yml,templates/hosts.j2,handlers/main.yml,defaults/main.yml}`, `ansible/roles/lab_network/{tasks/main.yml,templates/10-lab-segment.link.j2,templates/60-lab-segment.yaml.j2,templates/lab-segment-nm.nmconnection.j2}`, `ansible/playbooks/platform.yml`, `ansible/playbooks/site.yml`

**Interfaces:**
- Consumes: hostvars `lab_hosts_entries`, `lab_nics`, `lab_segment_macs`.
- Produces:
  - the monitored NIC renamed **`mon0`**, the sensor capture NIC **`capture0`**, via systemd `.link` files keyed on MAC;
  - `mon0` statically addressed: netplan on Ubuntu, NetworkManager keyfile on Kali;
  - `capture0` up, without IP, promiscuous;
  - `/etc/lab/nat_iface` and `/etc/lab/nat_cidr` = the interface carrying the default route at provisioning time, and its address/prefix (written only while that route exists, so isolation never overwrites them);
  - time zone UTC;
  - `/etc/hosts` from the template;
  - sshd: key-only auth, `PermitRootLogin no`;
  - apt cache updated and a full upgrade on the first run (tagged `upgrade`);
  - persistent journald.

- [ ] **Step 1:** Implement both roles (FR comments) and `platform.yml` (hosts: all; roles: common, lab_network).
- [ ] **Step 2: Verify.** Run `lab run platform.yml`, twice. Expected: the second run has `changed=0` on every host. Then `lab run --adhoc "kali" "ip -br addr show mon0"`. Expected: `mon0 UP 192.168.10.10/24`.
- [ ] **Step 3: Commit** `feat(ansible): add common baseline and segment NIC configuration`

### Task 10: Role `chrony` (lab time source)

**Files:**
- Create: `ansible/roles/chrony/{tasks/main.yml,templates/chrony.conf.j2,handlers/main.yml}`; modify `platform.yml`

**Interfaces:**
- Produces:
  - controller: `server` from pool when NAT is up, `local stratum 10`, `allow 192.168.99.0/24`;
  - all others: `server 192.168.99.5 iburst prefer` only.

- [ ] **Step 1:** Implement the role and add it to `platform.yml`.
- [ ] **Step 2: Verify.** Run `lab run platform.yml --tags chrony`, then `lab run --adhoc all "chronyc -n tracking"`. Expected: every non-controller host shows `Reference ID … (192.168.99.5)` and `System time` under 0.05 s. The check is codified in Task 14.
- [ ] **Step 3: Commit** `feat(ansible): add lab NTP server and clients`

### Task 11: Role `nftables` (flow matrix enforcement)

**Files:**
- Create: `ansible/roles/nftables/{tasks/main.yml,templates/nftables.conf.j2,handlers/main.yml}`; modify `platform.yml`

**Interfaces:**
- Consumes: `lab_firewall_rules`, `lab_nics`.
- Produces: table `inet lab`. Rules match on **addresses, not interface names** (names differ between Ubuntu, Kali and providers): `ip saddr <rule.saddr> ip daddr <lab_nics[rule.net]> <proto> dport <ports> accept comment "flow <id>"`.
  - `input` chain `policy drop`: lo, established/related, the generated rules, and tcp/22 from the NAT /24 to the NAT address (needed by Vagrant SSH; the NAT address and /24 come from `ansible_default_ipv4` captured at provisioning into `/etc/lab/nat_cidr`);
  - `forward` chain `policy drop`;
  - `output` chain `policy accept`.

- [ ] **Step 1:** Implement the role, with `nft -c -f` validation before reload.
- [ ] **Step 2: Verify.** Run `lab run platform.yml --tags nftables`. Then from kali, `nc -zw3 192.168.99.120 22` (kali → target admin SSH) must **fail**, while the controller → kali SSH (Ansible itself) keeps working. Re-run: `changed=0`.
- [ ] **Step 3: Commit** `feat(ansible): enforce the flow matrix with nftables`

### Task 12: Role `sensor_capture` and the mirroring check

**Files:**
- Create: `ansible/roles/sensor_capture/{tasks/main.yml,templates/lab-capture-offload.service.j2}`, `ansible/playbooks/verify/mirroring.yml`; modify `platform.yml`

**Interfaces:**
- Produces:
  - systemd unit `lab-capture-offload.service` (oneshot, before `suricata.service`/`zeek.service`): `ethtool -K capture0 gro off lro off tso off gso off rx off tx off` and `ip link set capture0 promisc on up`;
  - `verify/mirroring.yml`:
    1. starts `timeout 30 tcpdump -ni capture0 -c 10 -w /tmp/lab-mirror.pcap 'icmp and host 192.168.10.10 and host 192.168.10.20'` async on the sensor;
    2. runs `ping -c 5 192.168.10.20` on kali;
    3. asserts `tcpdump -r … | grep -c 'ICMP echo'` ≥ 10 (requests + replies).

- [ ] **Step 1:** Implement the role and the play.
- [ ] **Step 2: Verify.** Run `lab run verify/mirroring.yml`. Expected: PASS. Negative check: with `capture0` set to `promisc off`, the play fails with a FR message "la sonde ne voit pas le trafic Kali↔cible" (then restore).
- [ ] **Step 3: Commit** `feat(sensor): prepare capture interface and verify traffic mirroring`

### Task 13: Isolation — `lab isolate`, `lab connect`, isolation check

**Files:**
- Create: `ansible/roles/isolation/{tasks/isolate.yml,tasks/connect.yml,templates/lab-isolation.nft.j2}`, `ansible/playbooks/isolate.yml`, `ansible/playbooks/connect.yml`, `ansible/playbooks/verify/isolation.yml`
- Modify: `lab.ps1`, `lab.sh` (subcommands `isolate`, `connect`, `verify isolation`)

**Interfaces:**
- Produces:
  - `isolate.yml`: on all hosts, `ip link set $(cat /etc/lab/nat_iface) down`; on kali, load table `inet lab_isolation` (output `policy drop`: lo, established, `ip daddr 192.168.10.0/24`, `ip daddr 192.168.99.5`).
  - `connect.yml`: the reverse, refused if `/vagrant/.lab/attack.lock` exists.
  - `verify/isolation.yml`: `any_errors_fatal: true`, unreachable = failure. It asserts:
    - the NAT iface `operstate` ≠ `up` on every host;
    - `ip route show default` is empty;
    - on kali, `timeout 3 bash -c '</dev/tcp/1.1.1.1/443'` fails and `getent hosts example.com` fails.

    It writes `/vagrant/reports/isolation/<UTC timestamp>.json` = `{"verified": bool, "hosts": {name: {"nat_down": bool, "default_route": bool, "egress_blocked": bool|null}}}`. The CLI exit code is 0 only when `verified` is true.

- [ ] **Step 1: Write the failing check first.** Run `lab verify isolation` while connected. Expected: exit 1, JSON `verified: false`.
- [ ] **Step 2:** Implement isolate/connect.
- [ ] **Step 3: Verify.**
  - `lab isolate && lab verify isolation`: expected exit 0.
  - Fail-closed check: `vagrant halt target`, then `lab verify isolation`. Expected: exit 1 with target reported unreachable.
  - `vagrant up target`, `lab isolate`, `lab connect`, then on kali `apt-get update`: expected success.
- [ ] **Step 4: Commit** `feat(safety): add isolation, reconnection and fail-closed isolation check`

### Task 14: `lab verify`, base snapshot, platform docs

**Files:**
- Create: `ansible/playbooks/verify.yml` (imports `verify/platform.yml`, `verify/mirroring.yml`), `ansible/playbooks/verify/platform.yml`, `docs/fr/architecture.md`, `docs/fr/composants/plateforme.md`, `scripts/tools/render_flows.py`
- Modify: `README.md`

**Interfaces:**
- Produces:
  - `verify/platform.yml` asserts:
    - every host reachable;
    - chrony offset < 0.05 s and synced to 192.168.99.5;
    - `nft list table inet lab` exists;
    - `mon0`/`capture0` state as expected;
    - UTC time zone.
  - `scripts/tools/render_flows.py config/ > docs/fr/flux.md` renders the flow matrix table, so the report's flow table comes from `lab.yml`.
  - CI checks that `docs/fr/flux.md` is up to date.

- [ ] **Step 1:** Implement the plays and the renderer, with a test `tests/unit/test_render_flows.py::test_renders_cahier_flows` (the output contains `| wazuh | splunk | 9997/tcp |`).
- [ ] **Step 2: Verify.** Run `lab test` (pass), then `lab verify`. Expected: all green on the lite baseline subset. Then `lab snapshot base`.
- [ ] **Step 3:** Write the FR docs:
  - `architecture.md`: networks, IP plan, why `admin`/NAT exist, isolation safety, the Mermaid diagram;
  - `plateforme.md`: every command, what each file does, how to rebuild on another PC, troubleshooting.
- [ ] **Step 4: Commit** `feat(verify): add platform verification, flow matrix rendering and docs`

### Task 15: CI and GitHub repository

**Files:**
- Create: `.github/workflows/ci.yml`

**Interfaces:**
- Produces: a workflow on push/PR with jobs `checks` (ubuntu-24.04: Python 3.12, `pip install -r scripts/controller/requirements.txt`, `ansible-galaxy collection install -r ansible/requirements.yml`, `bash scripts/ci/check.sh`, the versions.json sync check, the flows doc check) and `powershell` (PSScriptAnalyzer on `lab.ps1` and `scripts/host/*.ps*1`, severity Error).

- [ ] **Step 1:** Write `ci.yml`.
- [ ] **Step 2:** Create the private repository and push: `gh repo create soc-lab --private --source . --remote origin`, then `git push -u origin main` and `git push -u origin feat/platform-foundation`.
- [ ] **Step 3: Verify.** Run `gh run watch` on the branch push. Expected: both jobs green. Fix and push until green.
- [ ] **Step 4:** Open a PR `feat/platform-foundation → main` (`gh pr create`). Description in FR, ending with the attribution line from the harness. Merge after the whole-branch review.
- [ ] **Step 5: Commit** (workflow) `ci: add lint, unit test and PowerShell analysis pipeline`

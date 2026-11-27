# SOC Lab: Design (4-member edition)

- **Date:** 2026-11-27
- **Source spec:** `Cahier_des_charges_Projet_SOC_3INFO.pdf` (ENICarthage, 3 INFO, Cybersecurity module, 2026/2027), called "the cahier" below.
- **Status:** approved by the team on 2026-11-27 (remaining decisions delegated to the designer, see §17)

---

## 1. Intent

The cahier asks a **team of 3** to build, in **3 weeks**, a lab Security Operations Center: network detection (Suricata + Zeek), host detection (Wazuh), centralization (Splunk), dashboards (Grafana), and validation by reproducible attacks from Kali, mapped to MITRE ATT&CK.

Our team has **4 members**. We therefore must:

1. deliver the full cahier (lots 1–6, deliverables L1–L5) to a high standard, because **the grading table (§7 of the cahier) scores only the baseline**;
2. add a clearly delimited **4th member's worth of work** that strengthens what is graded (correlation, attack analysis, demo) and turns the lab into a complete *detect → respond → learn* SOC loop;
3. make everything **fully automated and portable**: development happens on a 16 GB laptop, the full lab runs on a teammate's high-resource PC, and anyone can rebuild the lab from the Git repository with one command.

The teacher may ask **any member to explain any line** of configuration (cahier §7, §8.5). Every automation and configuration choice must therefore be readable, commented, and documented. Clever but opaque solutions are rejected.

## 2. Goals, non-goals, anti-goals

### Goals
- G1: Implement every item of cahier lots 1–6, mapped one-to-one (see §7).
- G2: Add three extensions, each an independent milestone:
  - **Lot 7: Automated response (SOAR-lite + case management)**
  - **Lot 8: Continuous detection validation (purple team / detection-as-code)**
  - **Lot 9: Deception & threat intelligence**
- G3: One-command build, isolate, attack, report, and teardown, on any host with a supported hypervisor plus Vagrant.
- G4: Attack scenarios run as code, with automatic measurement (detection delay, coverage, false positives). The test register (L4) and an ATT&CK Navigator layer are generated automatically.
- G5: Configuration as code for every deliverable artefact (L2 configs, L3 dashboards JSON and saved searches all live in Git).

### Non-goals
- Production-grade scale or high availability (no Splunk clustering, no Wazuh cluster, no indexer replication).
- Windows / Active Directory endpoints (RAM budget; the cahier targets a Linux server).
- Real malware, internet-facing services, or any traffic outside the lab.
- Writing the report prose or slides (L1/L5). This design produces the material for them (generated register, metrics, diagrams, per-component docs); the writing is a later, separate request.

### Anti-goals (failure even if it "works")
- **Any attack traffic leaving the isolated lab.** The cahier (§4.7) punishes this with a zero grade and disciplinary action. Isolation is enforced by code (see §5.4), not by memory.
- Automation the team cannot explain line by line.
- Diverging from the cahier's architecture (components, IP plan, flows) without a written justification.
- Extensions that destabilize the graded baseline demo (e.g. automatic blocking that cuts Kali off in the middle of an unrelated scenario).

## 3. Constraints

| Constraint | Detail |
|---|---|
| Dev host | Windows 11 Pro, i5-10300H (4C/8T), **16 GB RAM**, VMware Workstation 17.6.1, WSL Ubuntu, Docker Desktop (Hyper-V platform active). Free disk: C: 32 GB, D: 73 GB. |
| Test host | Teammate's PC, "much more memory". **Assumed** Windows + VMware Workstation, ≥ 32 GB RAM. To confirm (see §17). |
| Duration | 3 weeks, three milestones checked by the teacher (end of each week, cahier §6). |
| Licences | Splunk must keep a full-feature licence through the defense. **Splunk Free has no alerting and no authentication** (which also breaks token auth for Grafana and the response service). Default: the 60-day trial (a fresh Splunk install restarts it). Recommended: the free **Splunk Developer licence** (10 GB/day, 6 months, needs a sign-up). All other components are free/open source (licences listed in Appendix A). |
| Ethics | Offensive tools only inside the isolated lab. NAT disabled and a snapshot taken before any attack (cahier §4.7). |
| IP plan | Cahier Table 2 is indicative but kept **exactly**. Additions are justified in §5. |
| Deliverables | L1 report (30–40 p), L2 config dossier (Git), L3 dashboards JSON + screenshots + saved searches, L4 test register, L5 15-min defense + ≤ 5-min backup video. |

Exact component versions are pinned in `config/versions.yml` (see §6.6). Version and compatibility facts verified on 2026-11-27 are recorded in Appendix A.

## 4. Approaches considered

| | Approach | Trade-off | Verdict |
|---|---|---|---|
| **A** | **Vagrant + Ansible, Ansible run from a controller VM inside the lab** | Host needs only a hypervisor + Vagrant. Identical behaviour on any PC. Depends on public base boxes (Bento, official Kali). Costs ~1 GB RAM for the controller. | **Chosen** |
| B | Packer-built golden images + PowerShell/vmrun wiring + Ansible from WSL | Full control, no third-party images, but ~2× the automation code, slower iteration, fragile WSL↔VMware networking that must be redone on each host. | Rejected: less portable |
| C | Mostly containers (Splunk, Wazuh, Grafana… in 2–3 VMs) | Lightest, fastest to iterate, but departs from the cahier's one-VM-per-role architecture (worth 4 points), so we would be defending a design the teacher did not ask for. | Rejected: does not respect the cahier |

The team asked for "the most portable, grab-and-plug-in version" of A. Refinements made for that:
- The **only host prerequisites** are a hypervisor (VMware Workstation 17 primary, VirtualBox 7 secondary) and Vagrant (+ the VMware plugin/utility when using VMware). Ansible, Python, and every tool run inside the VMs.
- A host CLI (`lab.ps1` on Windows, `lab.sh` on Linux) wraps the workflow and checks prerequisites first, with actionable error messages.
- **Hybrid install policy:** cahier components (Suricata, Zeek, Wazuh, Splunk, Grafana, Apache/DVWA) are installed **natively** with real config files the teacher can inspect. Extension tools that officially ship as containers (DFIR-IRIS, MISP, Cowrie, our response service) run in **Docker Compose inside their VM**.
- **Self-hosted, pinned artifact store.** HashiCorp's public box registry (HCP Vagrant) **stops operating on 2026-12-31** (Appendix A). A lab that pulls `bento/ubuntu-24.04` or `kalilinux/rolling` from it would stop building on a fresh PC before or during the defense period. The Splunk Enterprise package is also 1.58 GB and should be downloaded only once. Therefore:
  - `config/artifacts.tsv` pins every large artifact: each box (name, version, provider, SHA-256) and the Splunk/UF `.deb` packages (version, build hash, SHA-512). It is a tab-separated file so the host scripts can read it without Python;
  - `lab store fetch` downloads them once into a local **artifact store** (default `D:\lab-store`, overridable with `$LAB_STORE`) and verifies checksums;
  - the Vagrantfile points each VM at a local box catalog (`metadata.json` with `file://` URLs) via `box_url`, so builds never contact HCP;
  - the store is mounted read-only on the controller, which distributes the Splunk packages to VMs over `admin`;
  - `lab store export` / `import` move the store between PCs (USB drive or shared folder; ~10 GB in total, the Kali box alone is ~5.8 GB).
  - **Long-term fallback (documented, not built unless needed):** rebuild boxes from official ISOs/images with the open-source Bento Packer templates and Kali's `kali-vm` build script.

## 5. Architecture

### 5.1 Networks

| Network | Subnet | Purpose | Host adapter | Notes |
|---|---|---|---|---|
| `monitored` | 192.168.10.0/24 | Cahier "réseau surveillé": attacker, target, decoy | **No** (host cannot be reached from Kali) | Sensor capture NIC attached in promiscuous mode, no IP. |
| `socmgmt` | 192.168.20.0/24 | Cahier "réseau de gestion SOC": log collection, SIEM, dashboards | Yes, 192.168.20.1 (= analyst browser, cahier Table 3) | |
| `admin` | 192.168.99.0/24 | **Addition:** out-of-band administration (Ansible SSH, NTP) | Yes, 192.168.99.1 (host CLI → controller only) | Justification: automation must keep working after NAT is cut, without putting Kali on the SOC network. Standard OOB-management practice. Firewalled: only SSH from the controller, NTP to the controller. |
| `nat` | hypervisor NAT | **Provisioning only** (package downloads). Must be NIC 1: the Vagrant VMware provider requires it. | n/a | Taken down on every VM by `lab isolate` before any attack (cahier §3.3, §4.7). |

How `monitored` is realised per provider:
- **VMware:** a **LAN segment** (`ethernetN.connectionType = "pvn"` + `pvnID` set through `v.vmx`, with `auto_config: false` and the IP set by Ansible). A LAN segment has no host adapter, no DHCP, and no subnet collision with Docker/WSL routes. The provider applies `v.vmx` keys after writing its own adapters, so this works in principle but is undocumented. It is the **first spike of M1**. Fallback: a pre-created custom vmnet without host adapter (`connectionType = "custom"`).
- **VirtualBox:** an internal network (`virtualbox__intnet`) with `--nic-promiscN allow-all` on the sensor's capture NIC (documented by Oracle as a full switch that supports promiscuous sniffing).

Promiscuous sniffing of unicast traffic between two other VMs on a VMware **Windows** host is not documented by Broadcom (it is confirmed on Linux hosts, which additionally need `/dev/vmnet*` permissions). It is therefore validated automatically with tcpdump on every `lab verify` (cahier lot 1.4, see §7).

`socmgmt` and `admin` are host-only networks (VMware vmnet / VirtualBox host-only), because the host needs to reach them.

### 5.2 Machines

`full` profile = teammate's PC. `lite` profile = 16 GB dev laptop. It runs either the subset being worked on (e.g. `lab up --only controller,target,sensor,kali`) or the whole baseline at reduced sizes (target ~10 GB of VMs in total, Docker Desktop stopped) so the graded demo can run on the laptop. Sizes are defaults in `config/lab.yml`. RAM figures for MISP, IRIS, and Splunk in a lab have no official source (vendor figures are production sizing). They are first estimates and get **measured during the spikes**, then adjusted in `lab.yml`.

| VM | Role | monitored | socmgmt | admin | full (vCPU/RAM) | lite RAM |
|---|---|---|---|---|---|---|
| `kali` | Attacker (cahier) | .10 | — | .210 | 2 / 3 GB | 1.5 GB |
| `target` | Ubuntu server: Apache + DVWA, OpenSSH, Wazuh agent, auditd (cahier) | .20 | .20 | .120 | 2 / 2 GB | 1 GB |
| `sensor` | Suricata + Zeek + Splunk UF (cahier) | capture, no IP | .11 | .111 | 4 / 4 GB | 2 GB |
| `wazuh` | Wazuh manager + Splunk UF (cahier) | — | .10 | .110 | 2 / 2 GB | 1 GB |
| `splunk` | Splunk Enterprise indexer + search head (cahier) | — | .30 | .130 | 4 / 6 GB | 3 GB |
| `grafana` | Grafana OSS (cahier) | — | .40 | .140 | 1 / 1 GB | 0.5 GB |
| `controller` | Ansible, lab NTP server, purple-team runner, lab CA | — | .5 | .5 | 1 / 1 GB | 0.75 GB |
| `decoy` | Cowrie honeypot + UF + Wazuh agent (Lot 9) | .30 | .21 | .121 | 1 / 1.5 GB | 1 GB |
| `soar` | DFIR-IRIS + `soc-responder` (Lot 7) | — | .50 | .150 | 2 / 4 GB | 3 GB |
| `misp` | MISP threat-intel platform (Lot 9), memory-tuned (InnoDB buffer and PHP limit reduced from the 2 GB defaults) | — | .60 | .160 | 2 / 5 GB | 4 GB |
| **Total** | | | | | **~29.5 GB** | per subset |

Host sizing: the full lab needs a host with **≥ 48 GB RAM** for comfort (VMs + host OS). On a **32 GB** host, run the baseline plus one extension VM at a time; lot toggles in `lab.yml` handle this.

All non-Kali VMs use **Ubuntu 24.04 LTS** (Bento box). Kali uses the official `kalilinux/rolling` box. Name resolution is via `/etc/hosts` generated from `config/lab.yml` (no DNS server).

### 5.3 Flows (cahier Table 3 + additions)

Cahier flows, kept as is:

| Source | Destination | Port | Content |
|---|---|---|---|
| target (Wazuh agent) | wazuh | 1514, 1515/tcp | agent events, enrollment |
| wazuh (UF) | splunk | 9997/tcp | alerts.json |
| sensor (UF) | splunk | 9997/tcp | eve.json, Zeek logs |
| grafana | splunk | 8089/tcp | REST API queries |
| analyst (host) | splunk | 8000/tcp | Splunk Web |
| analyst (host) | grafana | 3000/tcp | Grafana |
| kali | target | variable | attack traffic (seen by sensor) |

Additions:

| Source | Destination | Port | Content | Lot |
|---|---|---|---|---|
| controller | all VMs | 22/tcp (admin) | Ansible, runner remote steps | infra |
| all VMs | controller | 123/udp (admin) | NTP (lab time source) | 1 |
| controller | splunk | 8089/tcp | runner queries detections | 8 |
| decoy (agent, UF) | wazuh / splunk | 1514-1515 / 9997 | Cowrie JSON, host events | 9 |
| kali | decoy | 22/tcp (monitored) | lured attacker → honeypot | 9 |
| splunk | soar | 443/tcp | alert webhooks | 7 |
| soar | splunk / wazuh / misp | 8089 / 55000 / 443 | enrichment, containment, IOC lookup and sharing | 7, 9 |
| sensor, splunk | misp | 443/tcp | IOC export pulls (Suricata rules, Zeek intel, CSV lookup) | 9 |
| analyst (host) | soar / misp | 443/tcp | IRIS and MISP web UIs | 7, 9 |

Every VM runs **nftables with a default-drop input policy** that allows exactly the flows above. The policy is generated per host from `config/lab.yml`, so the flow matrix in the report and the firewall rules come from the same source.

### 5.4 Isolation and the safety interlock (cahier §4.7)

Defense in depth, enforced by code:

1. **Network design:** `monitored` has no host adapter and no gateway. Kali's only non-lab interfaces are `nat` (provisioning) and `admin` (firewalled: SSH in from the controller only).
2. **`lab isolate`:** an Ansible play brings the NAT interface **administratively down inside every guest** (literal compliance with "l'interface NAT de chaque machine est désactivée", and portable across providers). It also applies an **egress allow-list on Kali** (nftables output: only 192.168.10.0/24, plus established replies on admin). The NIC is not disconnected host-side: the Vagrant VMware provider reads each VM's address from the NAT lease, so a host-side disconnect would break `vagrant up`/`ssh`.
3. **Isolation is deliberately not persistent.** A rebooted VM comes back connected. Safety does not rely on remembering state: it relies on the interlock checking reality right before each attack.
4. **Interlock:** `lab attack` first runs `lab isolate` (idempotent), then refuses to start unless every check passes:
   - NAT link down on all VMs;
   - no default route out;
   - external IP and DNS unreachable from Kali;
   - a pre-attack snapshot exists.

   The result is written into the test register, so the report proves isolation for each run.
5. **`lab connect`:** the reverse operation, for package updates. It refuses while an attack run is in progress. While isolated, Vagrant commands that need SSH (`vagrant ssh`, `vagrant provision`) are unavailable by design; the host CLI reaches the controller over `admin`.

### 5.5 Time synchronisation (cahier lot 1.3)

Chrony everywhere. The `controller` is the lab time server (`local stratum 10` so it keeps serving when isolated; upstream NTP when NAT is up). All other VMs sync to it over `admin`. A verify step asserts every VM's offset is < 50 ms. This is required because correlation and detection-delay measurement depend on consistent clocks. The runner timestamps attack starts on the controller, the single reference clock.

## 6. Automation and portability

### 6.1 Host workflow

Host prerequisites: hypervisor + Vagrant (+ `vagrant-vmware-desktop` plugin and Vagrant VMware Utility for VMware). `lab init` checks these and prints exact install commands (winget on Windows) for anything missing.

| Command | Effect |
|---|---|
| `lab init` | Check prerequisites; generate secrets (Ansible Vault + random passwords), the lab SSH keypair, and `.lab/` local state (all gitignored). |
| `lab store fetch\|export\|import` | Manage the pinned artifact store (boxes, Splunk packages), §4. |
| `lab up [--profile full\|lite] [--only vm1,vm2]` | Create/boot VMs, then provision everything from the controller. Idempotent. |
| `lab provision [--tags suricata,...]` | Re-run Ansible (all or tagged roles). |
| `lab verify` | Run verification plays (§14): services up, data flowing, mirroring works, clocks synced, idempotence. |
| `lab isolate` / `lab connect` | Cut / restore NAT (§5.4). |
| `lab snapshot <name>` / `lab restore <name>` | Vagrant snapshots on all running VMs. |
| `lab attack <scenario\|all>` | Interlock → snapshot → run scenarios → measure → generate reports (§9). |
| `lab report` | Regenerate the test register (Markdown + CSV), ATT&CK Navigator layer, metrics summary. |
| `lab creds` | Print the generated URLs and credentials for the UIs. |
| `lab status` / `lab destroy` | VM state / teardown. |

After first boot, the host CLI talks to the controller over the `admin` network with the lab SSH key, so commands keep working after NAT is cut.

### 6.2 Single source of truth

`config/lab.yml` describes every VM (box, CPUs, RAM per profile, NICs and IPs, enabled lots) and every lot toggle (`response.containment: enabled|dry-run`, etc.). It is read by:
- the `Vagrantfile` (Ruby `YAML.load_file`);
- a small Ansible dynamic inventory script (`ansible/inventory/lab_inventory.py`) that turns VMs into hosts and groups;
- templates that generate `/etc/hosts`, nftables rules, and the flow-matrix table for the report.

### 6.3 Vagrant layer
- Providers: `vmware_desktop` (primary, tested on both PCs) and `virtualbox` (secondary). Provider-specific settings (LAN segment / intnet, promiscuous mode) live in isolated provider blocks. `VAGRANT_DEFAULT_PROVIDER` is set by the CLI so a stray VirtualBox install is never picked by accident.
- NIC order: `nat` (Vagrant-managed, must be first), `admin`, then `socmgmt` and/or `monitored`.
- Each VM gets a tiny shell provisioner that installs the **lab SSH public key** generated by `lab init`. This avoids Vagrant's per-provider private-key paths (`.vagrant/machines/<vm>/<provider>/private_key`).
- **Ansible runs only on the `controller`, defined last** so every other VM exists first. The controller is provisioned by shell scripts, not Vagrant's `ansible_local` installer:
  1. create a Python virtualenv with **pinned `ansible-core` 2.21.x** (the newest line that supports Ubuntu 24.04's Python 3.12) and pinned collections;
  2. copy the lab private key to `~/.ssh` with mode 0600;
  3. run `ansible-playbook` with `ANSIBLE_CONFIG` set explicitly.

  This avoids `ansible_local`'s unpinned PPA install, its PEP 668 failure with pip on Ubuntu 24.04, the deprecated `--inventory-file` flag, and Ansible ignoring `ansible.cfg` in world-writable synced folders.
- VMs come up sequentially (the VMware provider does not parallelize).
- `VAGRANT_HOME` and the box store are recommended on the larger disk (the Kali box is ~10 GB once unpacked; C: has 32 GB free on the dev PC).
- Host compatibility handled by `lab init`:
  - **Workstation 26H1+** is not detected by Vagrant VMware Utility 1.0.24 (open upstream bug). `lab init` detects it and applies the community registry workaround after confirmation.
  - **Linux hosts on VMware** need the `vmrun -T player` plugin workaround and `/dev/vmnet*` permissions for sniffing. These are documented; VirtualBox is the recommended provider on Linux hosts.
  - Hyper-V active (Docker Desktop/WSL2) makes VMware run in the slower WHP mode. `lab init` warns and recommends quitting Docker Desktop during lab use.

### 6.4 Ansible layer
- One role per component (`common`, `chrony`, `nftables`, `lab_pki`, `sensor_capture`, `suricata`, `zeek`, `wazuh_manager`, `wazuh_agent`, `auditd`, `target_web`, `splunk`, `splunk_uf`, `grafana`, `kali`, `iris`, `soc_responder`, `cowrie`, `honeytokens`, `misp`, `controller`), plus one playbook per lot (`site.yml` imports them in order).
- Roles are idempotent: a second run reports `changed=0`, and `lab verify` asserts this.
- Secrets live in Ansible Vault (`group_vars/all/vault.yml`), encrypted with a per-install random password kept in `.lab/vault-pass` (gitignored). No secret ever enters Git.
- **Lab PKI:** the controller runs a small lab CA (`community.crypto`) that issues TLS certificates for Splunk Web, Splunk REST, UF→indexer (9997 TLS), Grafana, IRIS, MISP, and the response service. "Practice what we preach" for a security project, and it removes self-signed-certificate warnings from the demo.
- Known gotcha, handled explicitly: synced folders are world-writable, so Ansible ignores `ansible.cfg` found by directory lookup, and SSH refuses world-readable keys. The controller therefore sets `ANSIBLE_CONFIG` explicitly and copies the lab key to `~/.ssh` with mode 0600.

### 6.5 Repository layout

```
.
├── README.md                    # quick start: lab init / lab up / lab attack all
├── lab.ps1, lab.sh              # host CLI (thin wrappers)
├── Vagrantfile
├── config/
│   ├── lab.yml                  # single source of truth (§6.2)
│   └── versions.yml             # pinned versions + checksums
├── ansible/
│   ├── ansible.cfg, requirements.yml
│   ├── inventory/lab_inventory.py, group_vars/
│   ├── playbooks/               # site.yml, lot1..lot9, isolate, connect, verify
│   └── roles/                   # one per component (§6.4)
├── detections/                  # detection-as-code (graded content lives here)
│   ├── suricata/local.rules
│   ├── zeek/site/*.zeek
│   ├── wazuh/local_rules.xml, local_decoder.xml
│   ├── splunk/apps/TA-soc-lab/  # parsing: props/transforms (forwarders + indexer)
│   ├── splunk/apps/soc_lab/     # searches, alerts, correlation, lookups, macros
│   ├── sigma/                   # vendor-neutral rules → SPL (Lot 8)
│   └── tests/                   # pcaps, log samples, expected results
├── dashboards/grafana/*.json    # provisioned dashboards = L3 export
├── services/soc-responder/      # Lot 7 Python service + tests + Dockerfile
├── purple/                      # Lot 8 runner + scenarios/*.yml + tests
├── docs/                        # architecture, per-component explanations, runbooks
└── .github/workflows/ci.yml     # Lot 8 CI
```

### 6.6 Engineering practices
- **Pinned versions with checksums** for every download (`config/artifacts.tsv`), software versions in `config/versions.yml`, pinned Ansible collections, pinned Python dependencies, pinned container image tags (digests where practical).
- `.gitattributes` forces **LF** for everything executed inside Linux VMs (shell, YAML, Python, Zeek, rules) and CRLF only for `.ps1`. CRLF in a shell script silently breaks provisioning from a Windows checkout.
- Linting: `yamllint`, `ansible-lint`, `ruff`, `shellcheck`, PSScriptAnalyzer.
- Small conventional commits per unit of work (`feat(suricata): …`), feature branches merged to `main`.
- Every config file a teacher might open carries comments explaining *why*, and `docs/components/<name>.md` explains each choice. This doubles as the L2 "dossier de configuration commenté".

## 7. Baseline: cahier lots 1–6

| Cahier item | Implementation |
|---|---|
| **Lot 1.1** study SOC/NIDS/HIDS/SIEM, compare Suricata/Zeek/Wazuh | `docs/study/` (team writes it; the design provides a structure and a comparison table skeleton) |
| 1.2 size and create VMs, virtual networks, snapshots | `config/lab.yml` + Vagrantfile; `lab snapshot base` after first successful verify |
| 1.3 clock sync | §5.5 |
| 1.4 traffic duplication validated with tcpdump | `sensor_capture` role: capture NIC up without IP, promiscuous, offloads (GRO/LRO/TSO/GSO) disabled via a systemd unit; verify play starts tcpdump on the sensor, makes Kali ping and curl the target, asserts the packets were captured |
| **Lot 2.1** Suricata: capture iface, HOME_NET, eve.json, offloading | Suricata **8.0.x** from the branch-pinned PPA `ppa:oisf/suricata-8.0`; AF_PACKET on the capture NIC; `HOME_NET: [192.168.10.0/24]`; eve.json with alert/http/dns/tls/ssh/flow/anomaly; commented `suricata.yaml` overrides |
| 2.2 suricata-update ET Open | systemd timer when NAT is up; verify play asserts the rule count is above a threshold and `suricata -T` passes |
| 2.3 ≥ 3 custom rules | `detections/suricata/local.rules`, SIDs 1000001+, each with `metadata: mitre_technique_id …`: SYN port scan (threshold by src), SQL injection in HTTP URI/body, attack-tool user-agents (sqlmap, Nikto, Hydra), SSH brute-force rate, limited SYN flood (S5), **honeytoken string leaving the server** (Lot 9 link) |
| 2.4 Zeek JSON logs: conn, dns, http, ssh, notice | Zeek **8.0.x** from the openSUSE OBS repo, pinned package `zeek-8.0` (not `zeek-lts`, which silently moved to 9.0, released one month ago); `policy/tuning/json-logs`; `zeekctl` standalone on the capture NIC |
| 2.5 ≥ 1 Zeek customization + explain Zeek vs Suricata | `detections/zeek/site/`: (1) SumStats **port-scan detector** raising `Scan::Port_Scan` notices, (2) tuned SSH brute-force detection, (3) HTTP attack-tool / SQLi notice script, (4) Intel framework fed by MISP (Lot 9). Docs explain signatures vs. metadata. |
| **Lot 3.1** Wazuh manager + agent enrollment | Wazuh **4.14.x pinned** (apt pin on the `4.x` repo). Wazuh 5.0 is in RC and removes the active-response API, manager-side rules, and port 1514 as the default, so it must not be picked up by accident. Manager only (no indexer/dashboard; alerts go to Splunk, saving ~4 GB), with `<vulnerability-detection>` and `<indexer>` **disabled** (they need the indexer and ~20 GB of disk otherwise). Agent on `target` (and `decoy`), enrollment with password from Vault. Docs links point to `documentation.wazuh.com/4.14/`, not `current`. |
| 3.2 FIM /etc, /var/www; auth logs; Apache logs; SCA | `ossec.conf` (agent): realtime FIM on `/etc`, `/var/www`, `/root/.ssh`; `/var/log/auth.log`; Apache access/error; SCA CIS Ubuntu 24.04 policy; **auditd** for execve/identity/honeytoken watches (needed by Lot 8/9 techniques) |
| 3.3 ≥ 2 local rules tested with wazuh-logtest | `detections/wazuh/local_rules.xml`, IDs 100100+: successful SSH login after brute force from the same IP (T1078), local account creation (T1136.001), web shell/PHP file dropped in `/var/www` (T1505.003), sqlmap/SQLi in Apache logs (T1190), honeytoken file read (T1552.001). Tests in `detections/tests/wazuh/` run by `wazuh-logtest` in a verify play and in CI. |
| 3.4 (optional) active response blocks IP after SSH failures | Wazuh `firewall-drop` on the brute-force rule with a 180 s timeout, toggleable in `lab.yml`. Lot 7 orchestrates the broader cases. |
| **Lot 4.1** Splunk, receiving 9997, dedicated indexes | Splunk Enterprise + UF **10.6.x** (pinned build, from the artifact store). Indexes `nids_suricata`, `nids_zeek`, `hids_wazuh` (cahier) + `deception`, `cti`, `soar`, `purple` (extensions). Receiving 9997 with TLS. |
| 4.2 UFs on sensor and wazuh, inputs.conf, props.conf | `splunk_uf` role; **our own TA** (`TA-soc-lab`) with sourcetypes `suricata:eve`, `zeek:<log>` (one per Zeek log), `wazuh:alerts`, `cowrie:json`. JSON is parsed at the forwarder with `INDEXED_EXTRACTIONS = json` and `TIMESTAMP_FIELDS` per source (the method in Wazuh's own Splunk guide), with `KV_MODE = none` on the search head to avoid duplicate fields. Own TA because the Splunk-built Zeek and Suricata add-ons and the Wazuh app are all **archived/unsupported**, and so that every line is explainable (justified in the report). |
| 4.3 field extraction verified (src, dest, signature, severity, rule id, agent) | `FIELDALIAS`/`EVAL` normalize to CIM-style names (`src`, `dest`, `src_port`, `dest_port`, `signature`, `severity`, `user`, `rule_id`, `agent`) so one search works across sources. A verify play asserts each field is present per sourcetype. |
| 4.4 ≥ 10 SPL searches, ≥ 4 alerts, 1 correlation | `soc_lab` app `savedsearches.conf`: ≥ 12 searches/reports; alerts: port scan, SSH brute force, FIM change, Suricata severity 1, plus extension alerts; **correlation (cahier example):** same src in a Suricata scan alert and Wazuh auth failures within 10 min (`stats` across indexes, not `join`); **advanced:** risk-based kill-chain correlation (each detection adds a risk score per src into a summary index; alert when a src crosses a threshold across ≥ 2 tactics in 30 min). Macros for index/sourcetype groups; ATT&CK lookup CSV maps rule → technique → tactic. |
| **Lot 5.1** Grafana + Splunk data source | Grafana OSS 13.x. The official Splunk data source requires Grafana Enterprise/Cloud, and the only community plugin is unsigned and abandoned (2022). **Chosen:** the Grafana-signed **Infinity** data source calling `POST /services/search/jobs` with `exec_mode=oneshot&output_mode=json` (results returned in one call), authenticated with a **Splunk bearer token of a read-only role**, TLS verified against the lab CA, and Splunk listed in Infinity's allowed hosts. No official example exists, so this is **spiked at the start of M4**, before dashboards are built on it. Choice and licence reasoning documented in the report (cahier §3.4 asks for exactly this justification). |
| 5.2 ≥ 3 dashboards, ≥ 12 panels | Provisioned from `dashboards/grafana/`: **SOC Overview**, **NIDS**, **HIDS** (≥ 12 panels total, incl. every example in the cahier). Extension dashboards: **Response** (MTTD/MTTR), **Detection Coverage** (ATT&CK), **Deception & CTI**. |
| 5.3 variables (period, src, severity), auto-refresh, JSON export | Template variables `$src`, `$severity`, `$agent`; refresh 30 s; the JSON files *are* the export (L3) |
| **Lot 6** S1–S5 scenarios, register, FP tuning, S1→S2 correlation, Splunk + Grafana visibility | Implemented by the Lot 8 runner (§9) so they are reproducible and measured: S1 nmap SYN + version scan (T1046), S2 Hydra vs OpenSSH (T1110), S3 Nikto then sqlmap vs DVWA (T1190), S4 SSH with compromised account → create user, modify sensitive file (T1136), S5 hping3 rate-limited (T1498). The register (L4) records command, start time, alerts per tool, detection delay, remarks, and corrections, generated automatically, then annotated by the team. |

Target specifics: DVWA pinned to a fixed commit, security level `low`; a deliberately weak account (`webadmin`) whose password is in the small lab wordlist used by S2. Both are documented as intentional and lab-only.

## 8. Lot 7: Automated response (SOAR-lite + case management)

**Goal:** close the loop *detect → triage → contain → document*, and measure time-to-respond.

- **DFIR-IRIS** (open-source incident response platform, LGPL-3.0) on `soar`, via its official Docker Compose, **pinned to v2.4.29**. It receives alerts, groups them into cases with timeline, IOCs, and ATT&CK tags. IRIS v3 (in beta) removes the v2 API routes (`/alerts/add`, `/manage/cases/add`), so the responder talks to IRIS through one small client module that can be switched to `/api/v2` later.
- **`soc-responder`**: our Python service (FastAPI, Docker, pytest).
  - Input: Splunk **webhook alert action** over HTTPS. Authentication: secret token in the path, plus a source-IP allow-list (Splunk only).
  - **Playbooks as YAML** (`services/soc-responder/playbooks/*.yml`): trigger (alert name) → steps. Step types:
    - `enrich`: related events for the same src across all indexes over the last 15 min (Splunk REST); agent info (Wazuh API); IOC reputation (MISP, Lot 9); ATT&CK mapping.
    - `case`: create or append an IRIS alert/case with the evidence.
    - `contain`: Wazuh 4.14 API (`POST /security/user/authenticate` → JWT, then `PUT /active-response?agents_list=<id>` with command `!firewall-drop`) on the target for the attacker IP, with a TTL.
    - `share`: push confirmed IOCs to MISP (Lot 9).
    - `record`: write an audit event to Splunk index `soar`.
  - **Guardrails:** never block addresses in `socmgmt`/`admin` or the allow-list; containment mode `enabled | dry-run` from `lab.yml`; rate limit; idempotency per (alert, src); every action audited.
- **Playbooks delivered:** SSH brute force → contain; S1→S2 correlation → contain + case; honeypot interaction → case + share IOC; MISP IOC match → case; FIM on web root → case (no auto-containment: a human decides).
- **Metrics:** MTTD (attack start → Splunk alert) and MTTR (alert → containment confirmed), shown on the Grafana **Response** dashboard and in the register.
- **Why custom instead of Shuffle or n8n:**
  - Shuffle requires OpenSearch (3 GB Java heap, ≥ 4 GB minimum, 8 GB recommended).
  - n8n's Sustainable Use License is source-available, not open source.
  - Our service stays a few hundred unit-tested lines that every member can explain, and IRIS already provides the industry-standard case-management part.

  This reasoning is documented in the report.
- **Demo moment:** Hydra starts; a few tens of seconds later Kali is cut off, and an IRIS case exists with the scan, the failures, the Zeek SSH records, and ATT&CK tags.

## 9. Lot 8: Continuous detection validation (purple team / detection-as-code)

**Goal:** prove the detection chain works, reproducibly, and keep proving it after every change.

- **Scenario catalogue** `purple/scenarios/*.yml`: id, ATT&CK technique(s), steps (executed on Kali via SSH over `admin`, or on `target` for post-compromise techniques), expected detections (Splunk searches with minimum counts per source), timeout, containment mode for the run.
- **Runner** (`purple/`, Python, runs on the controller):
  1. safety interlock (§5.4);
  2. record t0 on the controller clock;
  3. execute the steps;
  4. poll Splunk REST for each expected detection;
  5. compute detection delay (first matching event `_time` − t0) and ingestion lag (`_indextime − _time`);
  6. write results to the `purple` index, `reports/register.md`/`.csv` (L4), and an **ATT&CK Navigator layer** JSON (ATT&CK v20, layer format 4.5; green detected / orange partial / red missed).
- **Atomic Red Team without PowerShell:** Invoke-AtomicRedTeam needs pwsh, and the Python `atomic-operator` is archived. The runner instead executes **official Atomic Red Team test YAML directly**, selected by GUID from a pinned ART commit. 498 of 509 Linux test rows use `sh`/`bash` executors. Only tests whose prerequisites work offline are selected.
- **Coverage beyond S1–S5** (Linux post-compromise, each with detections via auditd/Wazuh, Zeek, or Suricata; executed as ART tests where one exists):
  - T1053.003 cron persistence
  - T1098.004 SSH authorized_keys
  - T1059.004 reverse shell
  - T1105 ingress tool transfer
  - T1548.001 setuid abuse
  - T1003.008 `/etc/shadow` access
  - T1070.002 log clearing
  - T1110.003 password spraying
  - T1552.001 credentials in files (honeytoken, Lot 9)
  - T1021.004 lateral SSH to the decoy (Lot 9)
- **False positives:** a `benign` scenario (normal browsing, successful admin SSH logins, package-like downloads) runs before the attacks. Any alert it triggers counts as a false positive; the register lists FPs and the tuning applied (cahier lot 6.2).
- **CI (GitHub Actions)** on every push:
  - lint (§6.6);
  - unit tests (responder, runner);
  - Suricata rule syntax (`suricata -T`) and **pcap regression** (committed pcaps of each scenario, captured by the sensor during runs → expected SIDs must fire);
  - Zeek scripts on the same pcaps → expected notices;
  - Wazuh rules through `wazuh-logtest` with sample logs → expected rule IDs;
  - Sigma rules → SPL conversion, checking the committed SPL is up to date.
- **Sigma:** a subset of host detections (5–8 rules) is authored or adapted from SigmaHQ in Sigma (vendor-neutral) and converted to SPL with sigma-cli 4 + pySigma-backend-splunk ≥ 3.0. The Splunk backend ships pipelines only for Windows/Sysmon, so we write **our own pySigma processing pipeline** that maps Sigma's Linux `auditd`/`builtin` log sources and fields to our sourcetypes and CIM-style fields. That pipeline is itself a showcase of detection engineering. Rules are restricted to auditd/builtin log sources, because SigmaHQ's Linux `process_creation` rules expect Sysmon-for-Linux fields we do not collect.

## 10. Lot 9: Deception & threat intelligence

**Goal:** high-fidelity, near-zero-false-positive detections, and intelligence that feeds every sensor.

**Deception**
- `decoy` host (monitored .30) runs **Cowrie 3.1.x** (SSH/Telnet honeypot, official image, configured via `COWRIE_*` environment variables) published on port 22 of its monitored IP, with a plausible hostname/banner (e.g. a backup server). Its real sshd listens only on `admin`. The image is distroless (no shell), so Cowrie's JSON log is bind-mounted to the host, where the UF and the Wazuh agent read it → `deception` index. Any interaction is an alert: no legitimate user ever connects.
- **Honeytokens on `target`**: fake credential files (e.g. a `.env` with DB credentials in a backup folder of the web root, a fake cloud-key file, a fake deploy SSH key), watched by auditd (`-w … -p r -k honeytoken`) → Wazuh rule level 13 (T1552.001). The fake key string is also a Suricata content match if it ever crosses the wire.
- **Breadcrumb kill-chain:** the honeytoken credentials point to the decoy. An attacker who exploits DVWA (S3) and reads them is lured to SSH into the decoy (T1021.004) → Cowrie alert → Lot 7 playbook opens a case and shares the IOC. The runner has a dedicated scenario for this chain.

**Threat intelligence**
- **MISP** on `misp` (official Docker). Seeded at provisioning, while NAT is up, with selected public OSINT feeds and a lab "adversary campaign" event authored as code (tool user-agents, hashes of the tool dropped in T1105, the C2 domain used by the beaconing technique).
- **Automatic exports** (scheduled jobs using `POST /events/restSearch` and `/attributes/restSearch` with an API key; the legacy `/events/nids/...` and `/events/csv` routes are deprecated):
  - MISP → Suricata rules file on the sensor (`returnFormat: suricata`, `to_ids: 1`, then rule reload);
  - MISP → Zeek Intel framework file (`intel.log`);
  - MISP → Splunk lookup CSV for an "IOC match" correlation search. The maintained `misp42splunk` app was considered; a plain CSV lookup is simpler to explain.
- **Feedback loop:** confirmed attacker IPs from Lot 7 and Cowrie sightings are pushed back to MISP. The chain demonstrated: *detect → respond → share → detect faster next time*.

## 11. Deliverables mapping

| Deliverable | Produced by |
|---|---|
| L1 report | Team writes it. Inputs: `docs/`, generated metrics/register/Navigator layer, architecture diagrams, flow matrix generated from `lab.yml`. Work split appears in the introduction (§12). |
| L2 config dossier | The Git repo itself: `detections/`, role templates (`suricata.yaml`, Zeek, `ossec.conf`, `local_rules.xml`, `inputs.conf`, `props.conf`, `savedsearches.conf`), all commented |
| L3 dashboards & alerts | `dashboards/grafana/*.json`, screenshots taken by a `lab report --screenshots` step (Grafana image renderer) or manually, `soc_lab` saved searches |
| L4 test register | `reports/register.md` + `.csv`, generated by the runner, annotated by the team |
| L5 defense | Demo script `docs/demo.md` (one command per step) + recorded backup video ≤ 5 min |

## 12. Team split (proposal, for the team to adjust)

| Member | Cahier lots | Extension | Theme |
|---|---|---|---|
| A: Platform | Lot 1 (+ automation, PKI, isolation interlock, NTP) | Lot 8 (runner, CI, Sigma) | "The lab is reproducible and measurable" |
| B: Network detection | Lot 2 (Suricata, Zeek, custom rules/scripts) | Lot 9 CTI (MISP → Suricata/Zeek/Splunk) | "The network is watched and fed with intel" |
| C: Host & SIEM | Lots 3 + 4 (Wazuh, Splunk app, searches, correlation, risk scoring) | Lot 9 deception (honeytokens, Cowrie) | "Every signal is centralized and correlated" |
| D: Visualization & response | Lots 5 + 6 (Grafana, scenarios & analysis) | Lot 7 (IRIS, responder, containment) | "The analyst sees, decides, and acts" |

Each member must still be able to explain the whole solution (cahier §7). `docs/` is written for that purpose.

### Who builds, where
Implementation is **sequential, by one implementer** (the team member driving development, with an AI coding agent) on the 16 GB dev PC (`lite` profile). The full lab is tested on the teammate's PC (`full` profile). The §12 split defines **ownership for the report and the defense** (each member studies, explains, and presents their parts), not parallel development. Shared contracts are nevertheless fixed early (M0/M4) and documented, so any member can extend their area later without breaking others:
- the `lab.yml` schema;
- index, sourcetype, and normalized field names;
- the scenario YAML schema;
- the ATT&CK lookup format.

## 13. Build order (each milestone leaves a working, useful lab)

| # | Milestone | Done when |
|---|---|---|
| M0 | Repo skeleton, `lab.yml`, `versions.yml`, artifact store (`lab store fetch`), Vagrantfile, host CLI, controller | `lab up --only controller` works on the dev PC from the local store |
| M1 | **Spike first:** LAN segment via `v.vmx` + promiscuous capture on the Windows VMware host. Then networks, all baseline VMs, `common`/chrony/nftables, isolation + interlock, mirroring check | `lab verify` passes Lot 1 checks |
| M2 | Target (Apache/DVWA/SSH), Kali tooling, Suricata, Zeek | eve.json + Zeek JSON show Kali→target traffic (cahier week-1 milestone, with M3) |
| M3 | Wazuh manager/agent, FIM, SCA, auditd, local rules | agent enrolled; logtest tests pass |
| M4 | **Spike first:** Grafana Infinity → Splunk oneshot query with bearer token + lab CA. Then Splunk + UFs + TA + `soc_lab` app (searches, alerts, correlation) | 3 sources searchable with normalized fields (cahier week-2 milestone) |
| M5 | Grafana + 3 baseline dashboards | ≥ 12 panels live |
| M6 | Runner + S1–S5 + register + Navigator layer | `lab attack all` produces L4 (cahier week-3 core complete) |
| M7 | CI: lint, unit, pcap regression, logtest, Sigma | green pipeline |
| M8 | Lot 7 response | brute force auto-contained, case in IRIS, MTTR on dashboard |
| M9 | Lot 9 deception | breadcrumb chain detected end to end |
| M10 | Lot 9 CTI | MISP IOCs reach Suricata, Zeek, Splunk; feedback loop works |
| M11 | Extended technique catalogue, VirtualBox provider, docs polish, demo script | full `lab attack all` green on the test PC |

M0–M6 are the graded core and are prioritized. **Cut line:** no extension work starts until M6 (`lab attack all` producing the register) passes on the test PC. Extensions then land in the order Lot 7 → Lot 8 → Lot 9. If time runs short, the project is still complete at any milestone boundary.

Disk: VM disks are thin-provisioned. Expect roughly 100–150 GB used for the full lab plus ~10 GB for the artifact store (to be measured; the cahier's own nominal sizes would add up to ~210 GB if fully allocated).

## 14. Verification strategy

| Where | What |
|---|---|
| CI (GitHub) | lint, unit tests, detection regression (pcaps, logtest, Sigma) |
| Dev PC (16 GB, `lite`) | each role on the subset of VMs it touches; idempotence (second run `changed=0`); component verify plays |
| Test PC (`full`) | full `lab up` from a clean clone → `lab verify` → `lab isolate` → `lab attack all` → reports. This is the acceptance test before each teacher checkpoint. |

Verify plays use Ansible `assert`/`uri`/`wait_for`/`command` (no extra framework) so they are as readable as the roles.

## 15. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Full lab RAM exceeds the test PC | Per-VM sizes in `lab.yml`; Lots 7/9 VMs can be disabled; MISP and IRIS could share one VM if needed |
| Promiscuous capture differs per provider/host OS | Automated tcpdump check in `lab verify`; documented provider-specific settings |
| Splunk trial expiry before the defense | Install date recorded; `lab status` shows days left; re-provisioning Splunk restarts a fresh trial; the Developer licence (6 months) removes the issue |
| Grafana ↔ Splunk via Infinity has no official example | Spike at the start of M4. Fallback: a tiny read-only "Splunk → JSON" proxy endpoint in `soc-responder` that Infinity calls with a plain GET |
| Wazuh 5.0 GA lands mid-project and gets installed | apt pin to 4.14.x; docs links pinned to `/4.14/` |
| IRIS v3 GA changes its API | Pinned image tags v2.4.29; one client module to adapt |
| MISP/IRIS/Splunk RAM higher than estimated | Measured during spikes; lot toggles; MISP memory tuning |
| Sigma Linux → Splunk needs a custom pipeline | Scope limited to 5–8 auditd/builtin rules; pipeline unit-tested in CI |
| Active response cuts off Kali mid-demo | TTL, dry-run mode, the runner controls containment per scenario |
| Downloads fail on the test PC network | Pinned URLs + checksums; `lab up` resumable; boxes and Docker images cached after the first run |
| Team cannot explain generated configs | Comments + `docs/components/*.md`; a walkthrough session per member before the defense |
| **HCP Vagrant registry shuts down 2026-12-31** | Self-hosted pinned box store (§4). Boxes must be fetched **before** 2026-12-31. Packer rebuild path documented. |
| Base boxes are frozen (Bento 2025-10, Kali 2026.2) | First provision runs a full package upgrade; package versions for the cahier components are pinned explicitly anyway |
| LAN segment via `v.vmx` is undocumented in Vagrant | First spike of M1; fallback custom vmnet without host adapter |
| Host-only networks leave stale host adapters on Windows and may collide with Docker/WSL subnets | Fixed, documented subnets; `lab init` checks the host routing table for collisions before creating networks |

## 16. Decisions made by the designer (open to override)
- Ubuntu 24.04 LTS for all non-Kali VMs; Kali official box.
- Pinned versions: Wazuh 4.14.x, Splunk/UF 10.6.x, Suricata 8.0.x, Zeek 8.0.x (mature previous LTS rather than 9.0.1, one month old), Grafana 13.x + Infinity 4.x, IRIS 2.4.29, Cowrie 3.1.x, MISP core 2.5.x, ansible-core 2.21.x.
- Isolation by guest-side interface shutdown + Kali egress allow-list + interlock (not host-side NIC disconnect, which breaks Vagrant).
- Ansible bootstrapped by our own shell script on the controller instead of Vagrant's `ansible_local` installer.
- Additional `admin` OOB network 192.168.99.0/24 and the IPs in §5.2 for extension VMs.
- Own Splunk TA instead of third-party add-ons (explainability).
- Custom `soc-responder` instead of Shuffle/n8n; DFIR-IRIS instead of TheHive (lighter, fully open source).
- Lab PKI with TLS everywhere it is supported.
- **Comments and docs in French** (team decision): every comment in configs, rules, playbooks, templates, and scripts, plus `docs/` and the README. Identifiers (variables, role names, file names) stay in English, following common practice.

## 17. Team answers and delegated decisions (2026-11-27)

| Topic | Resolution |
|---|---|
| Comment/doc language | **French** (team). |
| Disk placement | **Everything large on D:** (team): artifact store `D:\lab-store`, `VAGRANT_HOME=D:\vagrant.d`, VM files under the repo on D:, installers and caches on D:. `lab init` sets these and refuses C: defaults for them. |
| Artifact download | **Approved** (team). Done immediately (deadline 2026-12-31). |
| Dates | Unknown → assume the 3 weeks start now. Graded core (M0–M6) first; cut line as in §13. |
| Demo machine | Unknown → support both. The `lite` profile is sized so the **whole baseline** (7 VMs) fits on the 16 GB laptop (~10 GB of VMs, Docker Desktop stopped), so the graded demo can run on it. Extensions are demonstrated on the test PC (`full`) or in the backup video. |
| Test PC | Unknown → `full` profile assumes ≥ 48 GB. A `standard` profile for 32 GB hosts runs the baseline + one extension VM at a time. Revisit when specs are known. |
| GitHub | Designer's call (delegated): a **private** repository under the logged-in account, used for CI (Lot 8). The cahier PDF is kept in the repo (private). |
| Splunk licence | Trial by default; the Developer licence remains recommended (optional sign-up by the team). |

## Appendix A: Verified facts (2026-11-27)

Checked against official docs, release APIs, and source code by two research passes. "Unverified" = no authoritative source; to be confirmed by spike.

| Topic | Fact | Design impact |
|---|---|---|
| Vagrant | 2.4.9 latest (BSL 1.1; `main` reverted to MIT on 2026-11-02). Plugin `vagrant-vmware-desktop` 3.0.5, Vagrant VMware Utility 1.0.24. winget: `Hashicorp.Vagrant`, `Oracle.VirtualBox`; the Utility is an MSI. | Host prerequisites in `lab init` |
| **HCP Vagrant** | No new box versions since 2026-10-01; **end of operations 2026-12-31**. | Self-hosted artifact store (§4) |
| Boxes | `bento/ubuntu-24.04` 202510.26.0: `vmware_desktop` + `virtualbox` amd64 (~0.8 GB). `kalilinux/rolling` 2026.2.0: vmware_desktop, virtualbox, libvirt, hyperv (~5.8 GB, Xfce desktop inferred). | Pinned in `versions.yml` |
| VMware provider | NIC 1 must be NAT. Static `private_network` creates a host-only vmnet with a host adapter (never removed on Windows). `v.vmx` keys are applied after the provider writes adapters → LAN segment (`pvn`) possible but undocumented. | §5.1 spike; guest-side isolation |
| VMware host issues | Workstation 26H1+ not detected by the Utility (issue #177, `.reg` workaround). Linux hosts: `vmrun -T player` bug (#171) and `/dev/vmnet*` permissions. Hyper-V on → WHP mode (slower). | `lab init` checks |
| Promiscuous | Hub-like sniffing on a LAN segment confirmed by VMware on a Linux host; Windows host **unverified**. VirtualBox intnet + `--nic-promiscN allow-all` documented. | tcpdump check in `lab verify` |
| Ansible | `ansible-core` 2.22 needs Python ≥ 3.13 → 2.21.x on Ubuntu 24.04. `ansible_local` pip mode hits PEP 668; `--inventory-file` deprecated (removed in 2.23). | Shell-bootstrapped pinned venv on the controller |
| Wazuh | 4.14.11 stable; **5.0 not GA** (rc2) and breaking (no AR API, rules move to indexer, port 1517, new paths). Manager-only install supported on Ubuntu 24.04. `wazuh-logtest` present (`-U` for CI). AR via `PUT /active-response` with JWT (900 s). | Pin 4.14.x; disable vuln-detection/indexer |
| Splunk | Enterprise + UF 10.6.2.5; direct `download.splunk.com` URLs work without login (Enterprise .deb 1.58 GB). Trial: 60 days, 500 MB/day. Free: no alerting, no auth. Developer licence: 10 GB/day, 6 months. Ubuntu 24.04 supported. No supported Suricata/Zeek/Wazuh add-ons (archived). | Own TA; artifact store; licence plan |
| Grafana | 13.3.2. Official Splunk data source = Enterprise only. Infinity 4.1.8 signed, supports POST form bodies + bearer auth. Splunk oneshot search returns results in one call. No official Infinity→Splunk example. | Spike in M4 |
| Suricata | 8.0.8 stable; `ppa:oisf/suricata-stable` and pinned `ppa:oisf/suricata-8.0` publish for noble. | Use the 8.0 PPA |
| Zeek | 9.0.1 = new LTS (2026-10-26); 8.0.11 previous LTS. OBS `zeek-lts` now = 9.0. JSON via `policy/tuning/json-logs.zeek` still valid. | Pin `zeek-8.0` |
| DFIR-IRIS | v2.4.29 stable (LGPL-3.0); v3 beta removes legacy routes. Official sizing is production (16 GB). | Pin 2.4.29; measure RAM |
| MISP | Core 2.5.53; `misp-docker` active (separate nginx image). RAM: no official figure (defaults suggest 6–8 GB untuned). restSearch exports for Suricata and CSV. `misp42splunk` maintained. | Memory tuning; measure |
| Cowrie | 3.1.8, image `cowrie/cowrie`, distroless, JSON log at `var/log/cowrie/cowrie.json`. | Bind-mount log to host |
| Sigma | pySigma 2.1.2, backend-splunk 3.0.1, sigma-cli 4.0.1 (safe policy by default). No Linux pipeline in the Splunk backend. | Custom pipeline |
| Atomic Red Team | Linux tests are mostly `sh`/`bash`; runnable without pwsh by parsing the YAML. Caldera 5.3.0 wants 8 GB+ (not used). | Runner executes ART YAML |
| ATT&CK | v20.1 current; Navigator 5.3.2; layer format 4.5. | Layer generator |
| SOAR options | Shuffle (AGPL) requires OpenSearch; n8n under the Sustainable Use License. | Custom responder |

"""Rendu du modèle nftables pour quelques machines du vrai laboratoire."""

from pathlib import Path

import jinja2
import pytest
import yaml

from labconfig import firewall_rules, from_dict

REPO = Path(__file__).resolve().parents[2]
TEMPLATE = REPO / "ansible" / "roles" / "nftables" / "templates" / "lab.nft.j2"


def config_with_all_lots():
    data = yaml.safe_load((REPO / "config" / "lab.yml").read_text(encoding="utf-8"))
    data["lots"] = {name: True for name in data["lots"]}
    return from_dict(data)


def render(vm: str, **extra) -> str:
    cfg = config_with_all_lots()
    env = jinja2.Environment(trim_blocks=True, undefined=jinja2.StrictUndefined)
    template = env.from_string(TEMPLATE.read_text(encoding="utf-8"))
    variables = {
        "inventory_hostname": vm,
        "lab_firewall_rules": firewall_rules(cfg, vm),
        "lab_nics": cfg.vms[vm].ips(),
        "group_names": list(cfg.vms[vm].groups),
        "nftables_nat_cidr": "192.168.130.0/24",
        "nftables_extra_input_rules": [],
        "nftables_extra_prerouting_rules": [],
        "nftables_log_drops": True,
    }
    variables.update(extra)
    return template.render(**variables)


def test_input_rule_matches_addresses_and_ports():
    text = render("kali")
    assert (
        "ip saddr 192.168.99.5 ip daddr 192.168.99.210 tcp dport { 22 }"
        ' accept comment "flux ssh-admin"' in text
    )
    assert 'meta l4proto icmp accept comment "flux icmp-admin"' in text


def test_any_protocol_flow_has_no_protocol_match():
    text = render("target")
    assert (
        'ip saddr 192.168.10.10 ip daddr 192.168.10.20 accept comment "flux monitored-services"'
        in text
    )


def test_policy_is_drop_and_table_replaced_atomically():
    text = render("splunk")
    assert "type filter hook input priority filter; policy drop;" in text
    assert "table inet lab\ndelete table inet lab\n" in text
    assert "flush ruleset" not in text


def test_docker_host_accepts_published_ports_by_original_destination():
    text = render("soar")
    assert (
        "ip saddr 192.168.20.1 ct status dnat ct original ip daddr 192.168.20.50"
        " meta l4proto tcp ct original proto-dst { 443 }"
        ' accept comment "flux analyst-iris (conteneur)"' in text
    )
    assert 'iifname "br-*" accept' in text


@pytest.mark.parametrize("vm", ["kali", "splunk", "sensor"])
def test_non_docker_hosts_forward_nothing(vm):
    assert 'iifname "docker0"' not in render(vm)


def test_extra_rules_rendered_with_comment_and_prerouting_chain_only_when_needed():
    assert "chain prerouting" not in render("decoy")
    redirect = "ip daddr 192.168.10.30 tcp dport 22 redirect to :2222"
    extra = [{"comment": "SSH du leurre vers Cowrie", "rule": redirect}]
    text = render("decoy", nftables_extra_prerouting_rules=extra)
    assert "type nat hook prerouting priority dstnat; policy accept;" in text
    assert f"# SSH du leurre vers Cowrie\n\t\t{redirect}" in text


def test_decoy_cowrie_ports_follow_the_flow_matrix():
    # Matrice : Kali → leurre 22/23 (honeypot), cible → leurre 22 (lateral-decoy).
    cfg = config_with_all_lots()
    group_vars = yaml.safe_load(
        (REPO / "ansible" / "inventory" / "group_vars" / "decoys.yml").read_text(encoding="utf-8")
    )
    lab_ips = {name: vm.ips() for name, vm in cfg.vms.items()}
    rules = [
        jinja2.Template(r["rule"]).render(lab_ips=lab_ips, lab_nics=lab_ips["decoy"])
        for r in group_vars["nftables_extra_input_rules"]
    ]
    target = lab_ips["target"]["monitored"]
    kali = lab_ips["kali"]["monitored"]
    target_rules = [r for r in rules if target in r]
    assert target_rules and all("2223" not in r for r in target_rules)
    assert any(kali in r and "2223" in r for r in rules)


def test_dhcp_replies_are_accepted_only_from_the_nat_subnet():
    text = render("target")
    dhcp = [line.strip() for line in text.splitlines() if "udp sport 67" in line]
    assert dhcp == ['ip saddr 192.168.130.0/24 udp sport 67 udp dport 68 accept comment "DHCP"']

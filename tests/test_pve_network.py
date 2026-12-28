"""Tests for ansible/templates/pve-interfaces.j2: one, two and three NICs."""

import pathlib

import jinja2

ROOT = pathlib.Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / "ansible" / "templates" / "pve-interfaces.j2"
SETTINGS = {
    "ansible_managed": "test",
    "vlans": {"servers": {"id": 20}, "cluster": {"id": 5}, "shared": {"id": 216}},
    "pve_vlans": ["servers", "cluster", "shared"],
    "pve_addresses": {"servers": "192.0.2.2/28", "cluster": "198.51.100.2/29"},
    "pve_gateway": "192.0.2.1",
    "pve_mtu": 9000,
}


def parse(text):
    """Each interface's settings, whatever order they're in."""
    out, current = {}, None
    for line in text.splitlines():
        words = line.split()
        if not words or line.startswith("#"):
            continue
        if words[0] in ("auto", "iface", "source"):
            current = out.setdefault(words[1], {})
            current[words[0]] = words[2:]
        else:
            assert words[0] not in current, line
            current[words[0]] = words[1:]
    return out


def render(**settings):
    env = jinja2.Environment(trim_blocks=True, undefined=jinja2.StrictUndefined)
    text = env.from_string(TEMPLATE.read_text()).render(SETTINGS | settings)
    return parse(text)


def test_one_nic_carries_everything():
    c = render(pve_nics=["eno1"])
    assert c["vmbr0"]["ovs_ports"] == ["eno1", "vlan20", "vlan5"]
    assert c["eno1"]["ovs_options"] == ["vlan_mode=native-untagged", "tag=20"]
    assert c["vlan20"]["gateway"] == ["192.0.2.1"]
    assert "gateway" not in c["vlan5"]
    assert c["eno1"]["ovs_mtu"] == c["vmbr0"]["ovs_mtu"] == ["9000"]
    assert "vmbr1" not in c and "bond0" not in c


def test_two_nics_keep_one_for_the_cluster():
    c = render(pve_nics=["eno1", "eno2"], pve_cluster_nic="eno1", pve_limit_vlans=True)
    assert c["vmbr0"]["ovs_ports"] == ["eno2", "vlan20"]
    assert c["vmbr1"]["ovs_ports"] == ["eno1", "vlan5"]
    assert c["vlan5"]["ovs_bridge"] == ["vmbr1"]
    assert c["eno2"]["ovs_options"][-1] == "trunks=5,20,216"
    assert c["eno1"]["ovs_options"][-1] == "trunks=5"
    assert "bond0" not in c


def test_three_nics_load_balance_the_rest():
    c = render(pve_nics=["eno1", "eno2", "eno3"], pve_cluster_nic="eno1")
    assert c["bond0"]["ovs_bonds"] == ["eno2", "eno3"]
    assert "lacp=active" in c["bond0"]["ovs_options"]
    assert c["vmbr0"]["ovs_ports"] == ["bond0", "vlan20"]
    assert c["eno2"]["iface"] == ["inet", "manual"]

"""Tests for ansible/files/ssdp-relay.py.

The packet test builds two networks with the relay between them, using Linux network
namespaces, and needs root; everywhere else it's skipped.
"""

import importlib.util
import ipaddress
import os
import pathlib
import re
import socket
import struct
import subprocess
import sys
import time

import jinja2
import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
PROGRAM = ROOT / "ansible" / "files" / "ssdp-relay.py"
RULES = ROOT / "ansible" / "templates" / "ssdp-relay.nft.j2"
spec = importlib.util.spec_from_file_location("ssdp_relay", PROGRAM)
ssdp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ssdp)

HOME = [ipaddress.IPv4Network("192.0.2.0/28")]
SEARCH = (
    b"M-SEARCH * HTTP/1.1\r\nHost: 239.255.255.250:1900\r\n"
    b'Man: "ssdp:discover"\r\nST: roku:ecp\r\n\r\n'
)


def packet(src="192.0.2.5", dst=ssdp.GROUP, port=1900, data=SEARCH, proto=17, frag=0):
    udp = struct.pack("!HHHH", 50000, port, 8 + len(data), 0) + data
    head = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(udp), 1, frag, 1, proto, 0)
    return head + socket.inet_aton(src) + socket.inet_aton(dst) + udp


def test_search_is_found_and_padding_removed():
    p = packet()
    assert ssdp.find_search(p + b"\0" * 9, HOME) == (HOME[0][5], p)


@pytest.mark.parametrize(
    "p",
    [
        packet(src="198.51.100.5"),  # not a network it serves
        packet(dst="192.0.2.9"),  # not the SSDP group
        packet(port=5353),
        packet(proto=6),
        packet(frag=0x2000),
        packet(data=b"NOTIFY * HTTP/1.1\r\n\r\n"),  # an announcement
        packet(data=SEARCH + b"x" * 1500),
        packet()[:-1],  # cut short
        packet()[:20],
        b"",
        b"\x60" + packet()[1:],  # not IPv4
        b"\x41" + packet()[1:],  # impossible header length
    ],
)
def test_anything_else_is_ignored(p):
    assert ssdp.find_search(p, HOME) is None


SEND = """
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(bytes.fromhex(sys.argv[1]), ("239.255.255.250", 1900))
"""
LISTEN = """
import socket, struct, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("239.255.255.250", 1900))
s.setsockopt(0, socket.IP_ADD_MEMBERSHIP, struct.pack("=4s4si",
    socket.inet_aton("239.255.255.250"), b"", socket.if_nametoindex("eth0")))
s.settimeout(3)
print("ready", flush=True)
try:
    while True:
        data, source = s.recvfrom(2000)
        print(source[0], data.hex(), flush=True)
except TimeoutError:
    pass
"""


def run(*cmd, **kwargs):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kwargs)


def inside(ns, *cmd):
    return ("ip", "netns", "exec", ns, *cmd)


def dropped(relay):
    rules = run(*inside(relay, "nft", "list", "chain", "inet", "ssdp_relay", "input"))
    return int(re.search(r"counter packets (\d+)", rules.stdout)[1])


def heard(listener, sender, data):
    """What the listener's network receives when the sender's network sends data."""
    p = subprocess.Popen(
        inside(listener, sys.executable, "-c", LISTEN),
        stdout=subprocess.PIPE,
        text=True,
    )
    assert p.stdout.readline() == "ready\n"
    run(*inside(sender, sys.executable, "-c", SEND, data.hex()))
    return p.communicate(timeout=10)[0].splitlines()


@pytest.mark.skipif(
    sys.platform != "linux" or os.geteuid() != 0, reason="needs root on Linux"
)
def test_packets_between_two_networks(tmp_path):
    names = home, relay, shared = "t-home", "t-relay", "t-shared"
    server = None
    try:
        for ns in names:
            run("ip", "netns", "add", ns)
        for ns, addr, eth in (
            (home, "192.0.2.5/28", "eth1"),
            (shared, "198.51.100.12/28", "eth2"),
        ):
            run(
                "ip",
                "link",
                "add",
                "eth0",
                "netns",
                ns,
                "type",
                "veth",
                "peer",
                "name",
                eth,
                "netns",
                relay,
            )
            # A veth pair leaves checksums unfinished; real network cards don't.
            run(*inside(ns, "ethtool", "-K", "eth0", "tx", "off"))
            run(*inside(ns, "ip", "addr", "add", addr, "dev", "eth0"))
            run(*inside(ns, "ip", "link", "set", "eth0", "up"))
            run(*inside(ns, "ip", "route", "add", "default", "dev", "eth0"))
            run(*inside(relay, "ip", "link", "set", eth, "up"))
        # The container's own address, on an interface the other two can't see.
        run(*inside(relay, "ip", "link", "add", "eth0", "type", "dummy"))
        run(*inside(relay, "ip", "addr", "add", "203.0.113.6/28", "dev", "eth0"))
        run(*inside(relay, "ip", "link", "set", "eth0", "up"))
        rules = tmp_path / "relay.nft"
        rules.write_text(
            jinja2.Template(RULES.read_text()).render(
                ansible_managed="test", ssdp_relay_listen="eth1", ssdp_relay_send="eth2"
            )
        )
        run(*inside(relay, "nft", "-f", str(rules)))
        server = subprocess.Popen(
            inside(
                relay,
                sys.executable,
                "-I",
                str(PROGRAM),
                "--listen",
                "eth1",
                "--send",
                "eth2",
                str(HOME[0]),
            ),
            stdout=subprocess.PIPE,
            text=True,
        )
        assert server.stdout.readline().startswith("relaying")
        time.sleep(1)

        # A search arrives on the other network unchanged, still from the phone.
        assert heard(shared, home, SEARCH) == [f"192.0.2.5 {SEARCH.hex()}"]
        # Nothing else does, and nothing goes the other way.
        assert heard(shared, home, b"NOTIFY * HTTP/1.1\r\n\r\n") == []
        assert heard(home, shared, SEARCH) == []
        assert server.poll() is None

        # The container drops what either network sends to its own address.
        # Without rp_filter, which could drop it first: this tests the firewall.
        for conf in ("all", "eth1", "eth2"):
            key = f"net.ipv4.conf.{conf}.rp_filter=0"
            run(*inside(relay, "sysctl", "-qw", key))
        for ns, eth in ((home, "eth1"), (shared, "eth2")):
            mac = inside(relay, "cat", f"/sys/class/net/{eth}/address")
            mac = run(*mac).stdout.strip()
            neigh = ("ip", "neigh", "replace", "203.0.113.6", "lladdr", mac)
            run(*inside(ns, *neigh, "dev", "eth0"))
            before = dropped(relay)
            ping = inside(ns, "ping", "-c1", "-W1", "203.0.113.6")
            assert subprocess.run(ping, check=False).returncode != 0
            assert dropped(relay) > before
    finally:
        if server:
            server.kill()
        for ns in names:
            subprocess.run(("ip", "netns", "del", ns), check=False)

"""Tests for ansible/files/ssdp-relay.py.

The packet test builds three networks with a router between them, using Linux network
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
    found = ssdp.find_search(packet() + b"\0" * 9, HOME)
    assert found == ("192.0.2.5", 50000, SEARCH)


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


def test_answer_packet_is_valid():
    p = ssdp.answer_packet("198.51.100.12", ("192.0.2.5", 50000), b"HTTP/1.1 200 OK")
    assert p[12:20] == socket.inet_aton("198.51.100.12") + socket.inet_aton("192.0.2.5")
    assert struct.unpack_from("!HHH", p, 20) == (1900, 50000, 8 + 15)
    assert p[28:] == b"HTTP/1.1 200 OK"
    # Summed with their own checksums in place, both parts come to 0.
    assert ssdp.checksum(p[:20]) == 0
    assert ssdp.checksum(p[12:20] + struct.pack("!HH", 17, len(p) - 20) + p[20:]) == 0


# The app: searches by multicast and prints what comes back within 3 seconds.
APP = """
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(bytes.fromhex(sys.argv[1]), ("239.255.255.250", 1900))
s.settimeout(3)
try:
    while True:
        data, source = s.recvfrom(2000)
        print(*source, data.hex(), flush=True)
except TimeoutError:
    pass
"""
# The device: prints what it's asked, and answers.
DEVICE = """
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("198.51.100.12", 1900))
print("ready", flush=True)
while True:
    data, source = s.recvfrom(2000)
    print(source[0], data.hex(), flush=True)
    s.sendto(b"NOTIFY * HTTP/1.1\\r\\n\\r\\n", source)
    s.sendto(b"HTTP/1.1 200 OK\\r\\nST: roku:ecp\\r\\n\\r\\n", source)
"""
ANSWER = b"HTTP/1.1 200 OK\r\nST: roku:ecp\r\n\r\n"


def run(*cmd):
    return subprocess.run(cmd, check=True, capture_output=True, text=True)


def inside(ns, *cmd):
    return ("ip", "netns", "exec", ns, *cmd)


def start(ns, *args):
    return subprocess.Popen(
        inside(ns, sys.executable, *args), stdout=subprocess.PIPE, text=True
    )


def dropped(relay):
    rules = run(*inside(relay, "nft", "list", "chain", "inet", "ssdp_relay", "input"))
    return int(re.search(r"counter packets (\d+)", rules.stdout)[1])


def search(ns, data):
    """What an app on this network gets back when it sends data."""
    return run(*inside(ns, sys.executable, "-c", APP, data.hex())).stdout.splitlines()


def cable(ns, name, router, peer):
    end = ("type", "veth", "peer", "name", peer, "netns", router)
    run("ip", "link", "add", name, "netns", ns, *end)
    run(*inside(ns, "ip", "link", "set", name, "up"))
    run(*inside(router, "ip", "link", "set", peer, "up"))


@pytest.mark.skipif(
    sys.platform != "linux" or os.geteuid() != 0, reason="needs root on Linux"
)
def test_packets_between_two_networks(tmp_path):
    names = home, relay, shared, router = "t-home", "t-relay", "t-shared", "t-router"
    running = []
    try:
        for ns in names:
            run("ip", "netns", "add", ns)
        # Home has the app and the relay's eth1 on it, so its side of the router is a
        # bridge. The relay's own network and the device's each have a cable.
        run(*inside(router, "ip", "link", "add", "home", "type", "bridge"))
        run(*inside(router, "ip", "link", "set", "home", "up"))
        cable(home, "eth0", router, "home-app")
        cable(relay, "eth1", router, "home-relay")
        cable(relay, "eth0", router, "containers")
        cable(shared, "eth0", router, "shared")
        for port in ("home-app", "home-relay"):
            run(*inside(router, "ip", "link", "set", port, "master", "home"))
        for ns, addr, dev in (
            (router, "192.0.2.1/28", "home"),
            (router, "203.0.113.1/28", "containers"),
            (router, "198.51.100.1/28", "shared"),
            (home, "192.0.2.5/28", "eth0"),
            (relay, "203.0.113.6/28", "eth0"),
            (shared, "198.51.100.12/28", "eth0"),
        ):
            run(*inside(ns, "ip", "addr", "add", addr, "dev", dev))
        run(*inside(router, "sysctl", "-qw", "net.ipv4.ip_forward=1"))
        for ns, gateway in (
            (home, "192.0.2.1"),
            (relay, "203.0.113.1"),
            (shared, "198.51.100.1"),
        ):
            run(*inside(ns, "ip", "route", "add", "default", "via", gateway))
        rules = tmp_path / "relay.nft"
        rules.write_text(
            jinja2.Template(RULES.read_text()).render(
                ansible_managed="test", ssdp_relay_listen="eth1"
            )
        )
        run(*inside(relay, "nft", "-f", str(rules)))

        device = start(shared, "-c", DEVICE)
        running.append(device)
        assert device.stdout.readline() == "ready\n"
        options = ("--listen", "eth1", "--from", str(HOME[0]), "--to", "198.51.100.12")
        server = start(relay, "-I", str(PROGRAM), *options)
        running.append(server)
        assert server.stdout.readline().startswith("relaying")
        time.sleep(1)

        # The app gets the device's answer, and only that, as if it came from the device.
        assert search(home, SEARCH) == [f"198.51.100.12 1900 {ANSWER.hex()}"]
        # Another search still works after the first one is forgotten.
        time.sleep(ssdp.WAIT)
        assert len(search(home, SEARCH)) == 1
        # Anything else isn't passed on, and the device's network can't search.
        assert search(home, b"NOTIFY * HTTP/1.1\r\n\r\n") == []
        assert search(shared, SEARCH) == []
        assert server.poll() is None
        device.kill()
        asked = device.communicate(timeout=10)[0].splitlines()
        assert asked == [f"203.0.113.6 {SEARCH.hex()}"] * 2

        # The container drops what the apps' network sends to its own address there.
        # Without rp_filter, which could drop it first: this tests the firewall.
        for conf in ("all", "eth1"):
            key = f"net.ipv4.conf.{conf}.rp_filter=0"
            run(*inside(relay, "sysctl", "-qw", key))
        mac = run(*inside(relay, "cat", "/sys/class/net/eth1/address")).stdout.strip()
        run(*inside(home, "ip", "route", "add", "203.0.113.6", "dev", "eth0"))
        neigh = ("ip", "neigh", "replace", "203.0.113.6", "lladdr", mac, "dev", "eth0")
        run(*inside(home, *neigh))
        before = dropped(relay)
        ping = inside(home, "ping", "-c1", "-W1", "203.0.113.6")
        assert subprocess.run(ping, check=False).returncode != 0
        assert dropped(relay) > before
    finally:
        for process in running:
            process.kill()
        for ns in names:
            subprocess.run(("ip", "netns", "del", ns), check=False)

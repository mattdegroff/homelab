"""Copy SSDP searches from one network to another, so an app can find a device there.

SSDP discovery is multicast, which routers don't forward. This listens on one
interface for searches (M-SEARCH) from the networks it's told to serve, and sends
each one out of the other interface unchanged. The device then answers the app
directly, through the router and its firewall. Nothing is ever copied back, and
anything that isn't a search is ignored.

Neither interface needs an IP address: it reads and writes packets below that level,
which takes CAP_NET_RAW.
"""

import argparse
import ipaddress
import socket
import struct

GROUP = "239.255.255.250"
GROUP_MAC = bytes.fromhex("01005e7ffffa")  # the Ethernet address of that group
PORT = 1900
ETH_P_IP = 0x0800
MAX_PACKET = 1500


def find_search(packet, networks):
    """(source address, packet without padding) if this IPv4 packet is an SSDP search
    from one of the networks, otherwise None."""
    if len(packet) < 28 or packet[0] >> 4 != 4:
        return None
    header = (packet[0] & 0x0F) * 4
    total, _, fragment = struct.unpack_from("!HHH", packet, 2)
    if header < 20 or not header + 8 <= total <= min(len(packet), MAX_PACKET):
        return None
    if fragment & 0x3FFF or packet[9] != socket.IPPROTO_UDP:
        return None
    if packet[16:20] != socket.inet_aton(GROUP):
        return None
    _, port, length = struct.unpack_from("!HHH", packet, header)
    if port != PORT or length != total - header:
        return None
    if not packet[header + 8 : total].startswith(b"M-SEARCH * HTTP/1.1\r\n"):
        return None
    source = ipaddress.IPv4Address(packet[12:16])
    if not any(source in network for network in networks):
        return None
    return source, packet[:total]


def relay(listen, send, networks):
    # Join the group, so switches that track multicast members send it here.
    member = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    member.setsockopt(
        socket.IPPROTO_IP,
        socket.IP_ADD_MEMBERSHIP,
        struct.pack(
            "=4s4si", socket.inet_aton(GROUP), b"", socket.if_nametoindex(listen)
        ),
    )
    # Protocol 0 until bind, so nothing from another interface gets in first.
    rx = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, 0)
    rx.bind((listen, ETH_P_IP))
    tx = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, 0)

    print(f"relaying SSDP searches from {listen} to {send}", flush=True)
    while True:
        packet, (_, _, kind, *_) = rx.recvfrom(65535)
        if kind == socket.PACKET_OUTGOING:
            continue
        if found := find_search(packet, networks):
            source, search = found
            tx.sendto(search, (send, ETH_P_IP, 0, 0, GROUP_MAC))
            print(f"search from {source}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--listen", required=True, help="interface the apps are on")
    parser.add_argument("--send", required=True, help="interface the devices are on")
    parser.add_argument(
        "networks", nargs="+", type=ipaddress.IPv4Network, help="who may search"
    )
    args = parser.parse_args()
    relay(args.listen, args.send, args.networks)

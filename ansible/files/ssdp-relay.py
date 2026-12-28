"""Pass SSDP searches on to devices on another network, so an app can find them.

SSDP discovery is multicast, which routers don't forward. This listens on one
interface for searches (M-SEARCH) from the networks it's told to serve, sends each
one straight to the listed devices, and passes their answers back to the app. The
answer holds the device's own address, so from there the app talks to it directly.
Anything that isn't a search, or an answer to one, is ignored.

The interface it listens on needs no IP address: it reads packets below that level,
which takes CAP_NET_RAW. Everything it sends goes through the container's gateway.
"""

import argparse
import ipaddress
import selectors
import socket
import struct
import time

GROUP = "239.255.255.250"
PORT = 1900
ETH_P_IP = 0x0800
MAX_PACKET = 1500
WAIT = 6  # seconds to wait for answers; searches allow devices up to 5
MAX_SEARCHES = 32  # at once


def find_search(packet, networks):
    """(app's address, app's port, message) if this IPv4 packet is an SSDP search from
    one of the networks, otherwise None."""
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
    source_port, port, length = struct.unpack_from("!HHH", packet, header)
    if port != PORT or not source_port or length != total - header:
        return None
    message = packet[header + 8 : total]
    if not message.startswith(b"M-SEARCH * HTTP/1.1\r\n"):
        return None
    source = ipaddress.IPv4Address(packet[12:16])
    if not any(source in network for network in networks):
        return None
    return str(source), source_port, message


def relay(listen, networks, devices):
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
    # Answers leave from port 1900, as a device's would, so one firewall rule fits.
    answers = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    answers.bind(("", PORT))

    ready = selectors.DefaultSelector()
    ready.register(rx, selectors.EVENT_READ)
    searches = {}  # app's (address, port): [socket its answers come to, when to stop]

    def send(sock, message, to):
        try:
            sock.sendto(message, to)
        except OSError as error:
            print(f"couldn't send to {to[0]}: {error}", flush=True)

    print(f"relaying SSDP searches from {listen} to {' '.join(devices)}", flush=True)
    while True:
        for key, _ in ready.select(timeout=1):
            if key.fileobj is not rx:
                message, (device, _) = key.fileobj.recvfrom(65535)
                if device in devices and message.startswith(b"HTTP/1.1 200 OK\r\n"):
                    send(answers, message, key.data)
                    print(f"answer from {device} to {key.data[0]}", flush=True)
                continue
            packet, (_, _, kind, *_) = rx.recvfrom(65535)
            if kind == socket.PACKET_OUTGOING:
                continue
            if not (found := find_search(packet, networks)):
                continue
            *app, message = found
            app = tuple(app)
            if app not in searches:
                if len(searches) >= MAX_SEARCHES:
                    continue
                print(f"search from {app[0]}", flush=True)
                searches[app] = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM), 0]
                ready.register(searches[app][0], selectors.EVENT_READ, app)
            searches[app][1] = time.monotonic() + WAIT
            for device in devices:
                send(searches[app][0], message, (device, PORT))
        for app, (sock, stop) in list(searches.items()):
            if time.monotonic() > stop:
                ready.unregister(sock)
                sock.close()
                del searches[app]


def address(text):
    return str(ipaddress.IPv4Address(text))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--listen", required=True, help="interface the apps are on")
    parser.add_argument(
        "--from",
        dest="networks",
        required=True,
        nargs="+",
        type=ipaddress.IPv4Network,
        help="who may search",
    )
    parser.add_argument(
        "--to",
        dest="devices",
        required=True,
        nargs="+",
        type=address,
        help="devices to ask",
    )
    args = parser.parse_args()
    relay(args.listen, args.networks, args.devices)

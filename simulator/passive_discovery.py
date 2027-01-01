"""Listen for unsolicited IPv4 mDNS/SSDP advertisements on an authorised local LAN.

No requests, port scans, ARP probes or connections to advertised devices. Only
pseudonymous service observations are sent to the user's HTTPS AIOps endpoint.
Run on a local gateway, not the OCI VM if your sensors are on a different LAN.
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import select
import socket
import time
from urllib.parse import urlsplit


GROUPS = (("mdns", "224.0.0.251", 5353), ("ssdp", "239.255.255.250", 1900))
LOCAL_RANGES = tuple(ipaddress.ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"))
MAX_BATCH = 32


def classify(protocol: str, data: bytes) -> str | None:
    """Protocol advertisements yield only a coarse hint, never proof of hardware identity."""
    data = data[:4096]
    lower = data.lower()
    if protocol == "mdns":
        if len(data) < 12 or not data[2] & 0x80:  # DNS response only
            return None
    elif protocol == "ssdp":
        if not (lower.startswith(b"notify ") and b"ssdp:alive" in lower):
            return None
    else:
        return None
    for hint, tokens in (
        ("mqtt", (b"_mqtt",)), ("coap", (b"_coap",)), ("printer", (b"_ipp", b"_printer", b"printer:")),
        ("home", (b"_hap", b"_matter", b"_homekit")), ("media", (b"mediarenderer", b"mediaserver", b"_airplay")),
        ("web", (b"_http", b"_https")),
    ):
        if any(token in lower for token in tokens):
            return hint
    return "generic"


def fingerprint(source: str, secret: str) -> str:
    # Separate domain label; raw source addresses do not leave the local gateway.
    return hmac.new(secret.encode(), ("lan-observation-v1:" + source).encode(), hashlib.sha256).hexdigest()


def listen(interface: str, network, secret: str, seconds: int = 15) -> tuple[list[dict], list[str]]:
    sockets = {}
    try:
        for protocol, group, port in GROUPS:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind(("", port))
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                                socket.inet_aton(group) + socket.inet_aton(interface))
                sock.setblocking(False)
                sockets[sock] = protocol
            except OSError:
                sock.close()
        if not sockets:
            raise RuntimeError("Neither multicast listener could start; check interface and firewall.")
        end = time.monotonic() + seconds
        observations = {}
        while time.monotonic() < end:
            ready, _, _ = select.select(list(sockets), [], [], max(0, end - time.monotonic()))
            for sock in ready:
                try:
                    data, (source, _) = sock.recvfrom(4096)
                except BlockingIOError:
                    continue
                addr = ipaddress.ip_address(source)
                if addr not in network or addr == ipaddress.ip_address(interface) or addr.is_multicast:
                    continue
                protocol = sockets[sock]
                hint = classify(protocol, data)
                if hint is None:
                    continue
                pseudonym = fingerprint(source, secret)
                key = (pseudonym, protocol)
                if key in observations or len(observations) < MAX_BATCH:
                    observations[key] = {"fingerprint": pseudonym, "protocol": protocol, "service_hint": hint}
        return list(observations.values()), sorted(sockets.values())
    finally:
        for sock in sockets:
            sock.close()


def submit(url: str, gateway_id: str, api_key: str, secret: str, observations: list[dict]):
    import requests

    raw = json.dumps({"observations": observations}, separators=(",", ":")).encode()
    timestamp, nonce = str(int(time.time())), secrets.token_hex(16)
    sig = hmac.new(secret.encode(), f"{timestamp}.{nonce}.".encode() + raw, hashlib.sha256).hexdigest()
    response = requests.post(url.rstrip("/") + "/api/v1/discovery", data=raw,
                             headers={"Content-Type": "application/json", "X-Device-Id": gateway_id,
                                      "X-API-Key": api_key, "X-Timestamp": timestamp,
                                      "X-Nonce": nonce, "X-Signature": sig},
                             timeout=15, allow_redirects=False)
    if response.status_code != 200:
        raise RuntimeError(f"Gateway submission rejected (HTTP {response.status_code}).")
    return response.json()


def main():
    import requests

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True, help="HTTPS origin of your AIOps server")
    parser.add_argument("--gateway-id", required=True)
    parser.add_argument("--interface", required=True, help="IPv4 address of your authorised local interface")
    parser.add_argument("--network", required=True, help="Authorised local IPv4 subnet, e.g. 192.168.1.0/24")
    parser.add_argument("--watch", action="store_true", help="Repeat observation every 30 seconds")
    parser.add_argument("--authorised", action="store_true", required=True, help="Confirm permission to monitor this LAN")
    args = parser.parse_args()
    parsed = urlsplit(args.url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ("", "/"):
        parser.error("Use a plain HTTPS origin; no credentials or path in URL.")
    try:
        net, interface = ipaddress.ip_network(args.network), ipaddress.ip_address(args.interface)
    except ValueError:
        parser.error("Invalid network/interface.")
    if net.version != 4 or interface.version != 4 or interface not in net or not any(net.subnet_of(r) for r in LOCAL_RANGES):
        parser.error("Interface must belong to the explicitly authorised private IPv4 subnet.")
    key = os.getenv("DISCOVERY_API_KEY") or getpass.getpass("Gateway API key: ")
    secret = os.getenv("DISCOVERY_SIGNING_SECRET") or getpass.getpass("Gateway signing secret: ")
    if not key or not secret:
        parser.error("Gateway credentials required.")
    while True:
        try:
            observations, protocols = listen(args.interface, net, secret)
            result = submit(args.url, args.gateway_id, key, secret, observations)
            print(f"Listeners: {', '.join(protocols)}; received {len(observations)} advertisement hints; server accepted {result['observations']}.")
        except (RuntimeError, OSError, requests.RequestException) as exc:
            # Never print a request or credentials.
            print(f"Discovery cycle failed: {type(exc).__name__}. Check network, HTTPS and gateway credentials.")
            if not args.watch:
                raise SystemExit(1) from None
        if not args.watch:
            break
        time.sleep(15)


if __name__ == "__main__":
    main()

#LAN device discovery is the process of identifying active hosts, IP/MAC addresses, open ports, and services on a local subnet.
import argparse
import ipaddress
import json
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any
#import scapy

from scapy.all import ARP, Ether, IP, TCP, conf, sr, srp

conf.verb = 0  # Quiet Scapy output


def discover_hosts(cidr: str, iface: str | None = None, timeout: float = 2.0) -> list[dict[str, str]]:
    """Send Layer 2 ARP requests to discover active hosts on the local subnet."""
    network = ipaddress.ip_network(cidr, strict=False)
    packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(network))
    answered, _ = srp(packet, iface=iface, timeout=timeout, retry=1)

    hosts: list[dict[str, str]] = []
    seen_ips: set[str] = set()
    for _, received in answered:
        ip = received.psrc
        if ip in seen_ips:
            continue
        seen_ips.add(ip)
        hosts.append({
            "ip": ip,
            "mac": received.hwsrc.lower(),
            "hostname": resolve_hostname(ip),
            "open_ports": [],
        })

    hosts.sort(key=lambda h: ipaddress.ip_address(h["ip"]))
    return hosts


def resolve_hostname(ip: str) -> str:
    try:
        name, _, _ = socket.gethostbyaddr(ip)
        return name
    except OSError:
        return ""


def scan_tcp_ports_scapy(
    ip: str,
    ports: list[int],
    iface: str | None = None,
    timeout: float = 1.0,
) -> list[int]:
    """Perform a TCP SYN scan using Scapy (sends RST to close half-open sockets cleanly)."""
    if not ports:
        return []

    pkt = IP(dst=ip) / TCP(dport=ports, flags="S")
    answered, _ = sr(pkt, iface=iface, timeout=timeout, retry=0)

    open_ports: list[int] = []
    for sent, received in answered:
        if received.haslayer(TCP) and received[TCP].flags & 0x12 == 0x12:  # SYN-ACK
            port = int(sent[TCP].dport)
            open_ports.append(port)
            # Politely send RST so we don't leave half-open state hanging
            rst = IP(dst=ip) / TCP(sport=sent[TCP].sport, dport=port, flags="R", seq=received[TCP].ack)
            sr(rst, iface=iface, timeout=0.2, retry=0)

    return sorted(set(open_ports))


def grab_banner(ip: str, port: int, timeout: float = 1.5) -> str:
    """Best-effort TCP banner grab for cleartext/handshake services."""
    probes: dict[int, bytes] = {
        80: b"HEAD / HTTP/1.0\r\nHost: local\r\n\r\n",
        8080: b"HEAD / HTTP/1.0\r\nHost: local\r\n\r\n",
    }
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if port in probes:
                sock.sendall(probes[port])
            data = sock.recv(256)
            text = data.decode("utf-8", errors="replace").strip()
            return text.splitlines()[0][:100] if text else ""
    except OSError:
        return ""


def enrich_host(
    host: dict[str, Any],
    ports: list[int],
    iface: str | None,
    workers: int,
) -> dict[str, Any]:
    open_ports = scan_tcp_ports_scapy(host["ip"], ports, iface=iface)
    services: list[dict[str, Any]] = []

    def _probe(p: int) -> dict[str, Any]:
        try:
            proto_name = socket.getservbyport(p, "tcp")
        except OSError:
            proto_name = "unknown"
        banner = grab_banner(host["ip"], p)
        return {"port": p, "service": proto_name, "banner": banner}

    with ThreadPoolExecutor(max_workers=min(workers, max(1, len(open_ports)))) as pool:
        futures = [pool.submit(_probe, p) for p in open_ports]
        for fut in as_completed(futures):
            services.append(fut.result())

    services.sort(key=lambda s: s["port"])
    host["open_ports"] = [s["port"] for s in services]
    host["services"] = services
    return host


def parse_ports(port_expr: str) -> list[int]:
    ports: set[int] = set()
    for part in port_expr.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start, end = map(int, part.split("-", 1))
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))
    return sorted(p for p in ports if 1 <= p <= 65535)


def main() -> None:
    parser = argparse.ArgumentParser(description="LAN device, port, and service discovery using Scapy.")
    parser.add_argument("cidr", help="Target subnet in CIDR notation, e.g. 192.168.1.0/24")
    parser.add_argument("--iface", default=None, help="Network interface name (optional)")
    parser.add_argument("--ports", default="22,53,80,139,443,445,8080", help="Comma/range TCP ports")
    parser.add_argument("--workers", type=int, default=16, help="Concurrency for service enrichment")
    parser.add_argument("--json-out", default=None, help="Write results to JSON file")
    args = parser.parse_args()

    ports = parse_ports(args.ports)
    hosts = discover_hosts(args.cidr, iface=args.iface)

    for host in hosts:
        enrich_host(host, ports=ports, iface=args.iface, workers=args.workers)

    print(f"{'IP':<16} {'MAC':<18} {'HOSTNAME':<28} {'OPEN PORTS / SERVICES'}")
    print("-" * 92)
    for h in hosts:
        svc_summary = ", ".join(
            f"{s['port']}/{s['service']}" + (f" ({s['banner']})" if s["banner"] else "")
            for s in h.get("services", [])
        )
        print(f"{h['ip']:<16} {h['mac']:<18} {h['hostname'][:27]:<28} {svc_summary}")

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(hosts, f, indent=2)
        print(f"\nSaved JSON report to {args.json_out}")


if __name__ == "__main__":
    main()
"""Local LAN IPv4 selection, subnet matching, and read-only firewall diagnostics."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import socket
import subprocess
import sys

try:
    import ifaddr
except ImportError:  # pragma: no cover - zeroconf normally pulls ifaddr
    ifaddr = None  # type: ignore[assignment]


_VIRTUAL_OR_VPN_KEYWORDS: tuple[str, ...] = (
    "vethernet",
    "wsl",
    "hyper-v",
    "virtualbox",
    "vbox",
    "vmware",
    "tailscale",
    "wireguard",
    "zerotier",
    "openvpn",
    "tap-",
    "wintun",
    "anyconnect",
    "cisco",
    "fortinet",
    "mullvad",
    "nordlynx",
    "proton",
    "bluetooth",
    "loopback",
    "teredo",
    "isatap",
    "docker",
)


def is_virtual_or_vpn_adapter(name: str) -> bool:
    low = name.lower()
    return any(kw in low for kw in _VIRTUAL_OR_VPN_KEYWORDS)


def _is_rfc1918_ipv4(ip_obj: ipaddress.IPv4Address) -> bool:
    # Restrict strictly to private LAN ranges (excluding 100.64.0.0/10 CGNAT/Tailscale).
    net_10 = ipaddress.IPv4Network("10.0.0.0/8")
    net_172 = ipaddress.IPv4Network("172.16.0.0/12")
    net_192 = ipaddress.IPv4Network("192.168.0.0/16")
    return ip_obj in net_192 or ip_obj in net_10 or ip_obj in net_172


def get_default_route_ipv4() -> str | None:
    """Ask the OS routing table which source IPv4 reaches non-local gateways (sends 0 packets)."""
    sock: socket.socket | None = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("192.0.2.1", 80))
        ip_str = str(sock.getsockname()[0])
        addr = ipaddress.IPv4Address(ip_str)
        if addr.is_loopback or addr.is_link_local or addr.is_unspecified:
            return None
        return ip_str
    except OSError:
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


@dataclass(frozen=True, slots=True)
class LocalNetworkInterface:
    adapter_name: str
    ip: str
    prefix_len: int
    is_virtual_or_vpn: bool
    is_default_route: bool
    is_rfc1918: bool

    @property
    def network(self) -> ipaddress.IPv4Network:
        return ipaddress.IPv4Network(f"{self.ip}/{self.prefix_len}", strict=False)


def list_local_ipv4_interfaces() -> list[LocalNetworkInterface]:
    """Return usable local non-loopback, non-APIPA IPv4 interfaces sorted by LAN priority."""
    default_ip = get_default_route_ipv4()
    found: list[LocalNetworkInterface] = []
    seen: set[str] = set()

    if ifaddr is not None:
        try:
            for adapter in ifaddr.get_adapters():
                nice = str(adapter.nice_name or adapter.name or "Adapter")
                virt = is_virtual_or_vpn_adapter(nice)
                for ip_info in adapter.ips:
                    if not isinstance(ip_info.ip, str):
                        continue
                    try:
                        addr = ipaddress.IPv4Address(ip_info.ip)
                    except ipaddress.AddressValueError:
                        continue
                    if addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast:
                        continue
                    ip_str = str(addr)
                    if ip_str in seen:
                        continue
                    seen.add(ip_str)
                    prefix = int(ip_info.network_prefix) if ip_info.network_prefix else 24
                    prefix = max(1, min(32, prefix))
                    found.append(
                        LocalNetworkInterface(
                            adapter_name=nice,
                            ip=ip_str,
                            prefix_len=prefix,
                            is_virtual_or_vpn=virt,
                            is_default_route=(ip_str == default_ip),
                            is_rfc1918=_is_rfc1918_ipv4(addr),
                        )
                    )
        except Exception:
            pass

    if not found:
        try:
            hostname = socket.gethostname()
            for info in socket.getaddrinfo(hostname, None, family=socket.AF_INET):
                ip_str = str(info[4][0])
                try:
                    addr = ipaddress.IPv4Address(ip_str)
                except ipaddress.AddressValueError:
                    continue
                if addr.is_loopback or addr.is_link_local or addr.is_unspecified or ip_str in seen:
                    continue
                seen.add(ip_str)
                found.append(
                    LocalNetworkInterface(
                        adapter_name="Local Interface",
                        ip=ip_str,
                        prefix_len=24,
                        is_virtual_or_vpn=False,
                        is_default_route=(ip_str == default_ip),
                        is_rfc1918=_is_rfc1918_ipv4(addr),
                    )
                )
        except OSError:
            pass

    if default_ip and default_ip not in seen:
        try:
            addr = ipaddress.IPv4Address(default_ip)
            found.append(
                LocalNetworkInterface(
                    adapter_name="Default Route",
                    ip=default_ip,
                    prefix_len=24,
                    is_virtual_or_vpn=False,
                    is_default_route=True,
                    is_rfc1918=_is_rfc1918_ipv4(addr),
                )
            )
        except ipaddress.AddressValueError:
            pass

    found.sort(
        key=lambda item: (
            0 if (item.is_default_route and not item.is_virtual_or_vpn) else 1,
            0 if not item.is_virtual_or_vpn else 1,
            0 if item.is_rfc1918 else 1,
            0 if item.ip.startswith("192.168.") else 1,
            item.ip,
        )
    )
    return found


def get_best_local_ipv4s() -> list[str]:
    """Return prioritized LAN IPv4 addresses (non-virtual adapters first)."""
    ifaces = list_local_ipv4_interfaces()
    preferred = [iface.ip for iface in ifaces if not iface.is_virtual_or_vpn]
    return preferred or [iface.ip for iface in ifaces]


def choose_best_peer_ipv4(
    candidates: list[str],
    local_interfaces: list[LocalNetworkInterface] | None = None,
) -> str:
    """Pick the most reachable peer IPv4 address, preferring same-subnet physical LAN IPs."""
    if local_interfaces is None:
        local_interfaces = list_local_ipv4_interfaces()

    parsed: list[ipaddress.IPv4Address] = []
    for raw in candidates:
        try:
            addr = ipaddress.IPv4Address(raw.split("%", 1)[0].strip())
        except ipaddress.AddressValueError:
            continue
        if addr.is_link_local or addr.is_unspecified or addr.is_multicast:
            continue
        parsed.append(addr)

    non_loopback = [a for a in parsed if not a.is_loopback]
    if not non_loopback:
        return str(parsed[0]) if parsed else (candidates[0] if candidates else "")

    phys_nets = [iface.network for iface in local_interfaces if not iface.is_virtual_or_vpn]
    all_nets = [iface.network for iface in local_interfaces]

    def rank(addr: ipaddress.IPv4Address) -> tuple[int, int, int, str]:
        in_phys_subnet = 0 if any(addr in net for net in phys_nets) else 1
        in_any_subnet = 0 if any(addr in net for net in all_nets) else 1
        rfc1918 = 0 if _is_rfc1918_ipv4(addr) else 1
        return (in_phys_subnet, in_any_subnet, rfc1918, str(addr))

    non_loopback.sort(key=rank)
    return str(non_loopback[0])


def query_windows_firewall_profile() -> tuple[str | None, bool | None]:
    """Read active Windows Defender Firewall profile cleanly without modifying anything."""
    if sys.platform != "win32":
        return None, None
    try:
        res = subprocess.run(
            ["netsh", "advfirewall", "show", "currentprofile", "state"],
            capture_output=True,
            text=True,
            timeout=2.0,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        out = res.stdout or ""
    except Exception:
        return None, None

    profile: str | None = None
    enabled: bool | None = None
    for line in out.splitlines():
        low = line.strip().lower()
        if "public profile" in low:
            profile = "Public"
        elif "private profile" in low:
            profile = "Private"
        elif "domain profile" in low:
            profile = "Domain"
        elif low.startswith("state"):
            if "on" in low:
                enabled = True
            elif "off" in low:
                enabled = False
    return profile, enabled


@dataclass(frozen=True, slots=True)
class NetworkDiagnostics:
    listen_port: int
    primary_ipv4: str | None
    lan_ipv4s: list[str]
    all_interfaces: list[LocalNetworkInterface]
    vpn_or_virtual_adapters: list[str]
    firewall_profile: str | None
    firewall_enabled: bool | None
    mdns_active: bool
    warnings: list[str]


def inspect_local_network(*, listen_port: int, mdns_active: bool) -> NetworkDiagnostics:
    """Gather safe local networking, VPN, and Windows Firewall profile diagnostics."""
    interfaces = list_local_ipv4_interfaces()
    lan_ips = [iface.ip for iface in interfaces if not iface.is_virtual_or_vpn]
    if not lan_ips:
        lan_ips = [iface.ip for iface in interfaces]
    primary_ipv4 = lan_ips[0] if lan_ips else None
    virt_names = sorted({iface.adapter_name for iface in interfaces if iface.is_virtual_or_vpn})

    fw_profile, fw_enabled = query_windows_firewall_profile()
    warnings: list[str] = []

    if primary_ipv4 is None:
        warnings.append("No active Wi-Fi or Ethernet LAN IPv4 address was detected.")
    if fw_profile == "Public" and fw_enabled:
        warnings.append(
            "Windows Firewall profile is set to 'Public'. Public networks often block local "
            "discovery and incoming device connections; switch home/office Wi-Fi to 'Private' "
            "in Windows Settings or explicitly allow Universal Clipboard on Private networks."
        )
    if virt_names:
        warnings.append(
            f"Virtual/VPN adapter(s) detected ({', '.join(virt_names[:2])}). "
            "Universal Clipboard prefers physical Wi-Fi/Ethernet IPs, but active full-tunnel "
            "VPNs may still isolate local Wi-Fi traffic."
        )
    if not mdns_active:
        warnings.append(
            "Local mDNS auto-discovery is currently inactive; use Advanced Manual IP & Port to pair."
        )

    return NetworkDiagnostics(
        listen_port=listen_port,
        primary_ipv4=primary_ipv4,
        lan_ipv4s=lan_ips,
        all_interfaces=interfaces,
        vpn_or_virtual_adapters=virt_names,
        firewall_profile=fw_profile,
        firewall_enabled=fw_enabled,
        mdns_active=mdns_active,
        warnings=warnings,
    )

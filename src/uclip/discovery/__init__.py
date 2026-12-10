"""Device discovery and local network diagnostics exports."""

from uclip.discovery.mdns import DiscoveredPeer, MdnsDiscoveryService
from uclip.discovery.network_info import (
    LocalNetworkInterface,
    NetworkDiagnostics,
    choose_best_peer_ipv4,
    inspect_local_network,
    list_local_ipv4_interfaces,
)

__all__ = [
    "DiscoveredPeer",
    "LocalNetworkInterface",
    "MdnsDiscoveryService",
    "NetworkDiagnostics",
    "choose_best_peer_ipv4",
    "inspect_local_network",
    "list_local_ipv4_interfaces",
]

"""Local network mDNS / DNS-SD service advertisement and discovery.

Grounded in Research Part II.3 [N3, M4, D8]:
- Advertises `_uclip._tcp.local.` with safe metadata (`v`, `id`, `name`) and NEVER
  places clipboard content in mDNS TXT records.
- Treats discovery solely as an unauthenticated candidate locator; authorization
  always requires pairing + pinned TLS 1.3 + Ed25519 identity verification.
- Degrades gracefully if multicast is blocked by firewall, client isolation, or sandbox.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import ipaddress
import logging
import socket
import time
from typing import Callable

from zeroconf import ServiceStateChange
from zeroconf.asyncio import AsyncServiceBrowser, AsyncServiceInfo, AsyncZeroconf

from uclip import PROTOCOL_VERSION, SERVICE_TYPE
from uclip.discovery.network_info import choose_best_peer_ipv4, list_local_ipv4_interfaces


@dataclass(frozen=True, slots=True)
class DiscoveredPeer:
    device_id: str
    device_name: str
    host: str
    port: int
    last_seen_monotonic: float
    is_simulated: bool = False
    platform_family: str = "unknown"

    @property
    def short_id(self) -> str:
        return self.device_id[:12]


def _collect_local_ipv4_addresses() -> list[bytes]:
    ifaces = list_local_ipv4_interfaces()
    addrs = [ipaddress.IPv4Address(item.ip).packed for item in ifaces if not item.is_virtual_or_vpn]
    if not addrs:
        addrs = [ipaddress.IPv4Address(item.ip).packed for item in ifaces]
    if not addrs:
        addrs.append(ipaddress.IPv4Address("127.0.0.1").packed)
    return addrs


class MdnsDiscoveryService:
    """Async mDNS/DNS-SD discovery wrapper using `python-zeroconf`."""

    def __init__(
        self,
        *,
        device_id: str,
        device_name: str,
        logger: logging.Logger,
        is_simulated: bool = False,
        platform_family: str = "unknown",
        max_peers: int = 128,
        on_peers_updated: Callable[[list[DiscoveredPeer]], None] | None = None,
    ) -> None:
        self._device_id = device_id
        self._device_name = device_name
        self._logger = logger
        self._is_simulated = is_simulated
        self._platform_family = platform_family
        self._max_peers = max(8, int(max_peers))
        self._on_peers_updated = on_peers_updated

        self._aiozc: AsyncZeroconf | None = None
        self._browser: AsyncServiceBrowser | None = None
        self._service_info: AsyncServiceInfo | None = None
        self._peers: dict[str, DiscoveredPeer] = {}
        self._service_name_to_id: dict[str, str] = {}
        self._running = False

    @property
    def is_running(self) -> bool:
        return self._running

    def discovered_peers(self) -> list[DiscoveredPeer]:
        return sorted(self._peers.values(), key=lambda p: p.device_name.lower())

    async def update_identity(self, device_id: str, listen_port: int) -> bool:
        await self.stop()
        self._device_id = device_id
        return await self.start(listen_port)

    async def refresh(self, listen_port: int) -> bool:
        """Restart mDNS advertisements/browser cleanly (e.g. after Wi-Fi switch or wake)."""
        await self.stop()
        return await self.start(listen_port)

    async def start(self, listen_port: int) -> bool:
        if self._running:
            return True
        try:
            self._aiozc = AsyncZeroconf()
            safe_label = "".join(ch for ch in self._device_name if ch.isalnum() or ch in ("-", "_"))[:20] or "uclip"
            instance_name = f"{safe_label}-{self._device_id[:8]}.{SERVICE_TYPE}"
            self._service_info = AsyncServiceInfo(
                type_=SERVICE_TYPE,
                name=instance_name,
                port=listen_port,
                addresses=_collect_local_ipv4_addresses(),
                properties={
                    b"v": str(PROTOCOL_VERSION).encode("ascii"),
                    b"id": self._device_id.encode("ascii"),
                    b"name": self._device_name.encode("utf-8")[:64],
                    b"sim": b"1" if self._is_simulated else b"0",
                    b"plat": self._platform_family.encode("ascii", errors="ignore")[:24],
                },
                server=f"{safe_label}-{self._device_id[:8]}.local.",
            )
            await self._aiozc.async_register_service(self._service_info, allow_name_change=True)
            self._browser = AsyncServiceBrowser(
                self._aiozc.zeroconf,
                SERVICE_TYPE,
                handlers=[self._on_service_state_change],
            )
            self._running = True
            self._logger.info(
                "mDNS discovery active for %s on port %d",
                SERVICE_TYPE,
                listen_port,
                extra={"stage": "discovery"},
            )
            return True
        except Exception as exc:
            self._logger.warning(
                "mDNS discovery unavailable (%s); direct host:port connection remains available",
                exc,
                extra={"stage": "discovery"},
            )
            await self.stop()
            return False

    async def stop(self) -> None:
        self._running = False
        if self._browser is not None:
            try:
                await self._browser.async_cancel()
            except Exception:
                pass
            self._browser = None
        if self._aiozc is not None:
            if self._service_info is not None:
                try:
                    await self._aiozc.async_unregister_service(self._service_info)
                except Exception:
                    pass
            try:
                await self._aiozc.async_close()
            except Exception:
                pass
            self._aiozc = None
        self._service_info = None
        self._peers.clear()

    def _on_service_state_change(
        self,
        zeroconf,
        service_type: str,
        name: str,
        state_change: ServiceStateChange,
    ) -> None:
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(self._handle_change_async(zeroconf, service_type, name, state_change))
        except RuntimeError:
            pass

    async def _handle_change_async(
        self,
        zeroconf,
        service_type: str,
        name: str,
        state_change: ServiceStateChange,
    ) -> None:
        if not self._running:
            return
        if state_change is ServiceStateChange.Removed:
            did = self._service_name_to_id.pop(name, None)
            if did and did in self._peers:
                self._peers.pop(did, None)
                if self._on_peers_updated is not None:
                    self._on_peers_updated(self.discovered_peers())
            return

        info = AsyncServiceInfo(service_type, name)
        ok = await info.async_request(zeroconf, 2000)
        if not ok or not info.port:
            return
        props = info.properties or {}
        raw_id = props.get(b"id")
        if not raw_id:
            return
        device_id = raw_id.decode("ascii", errors="ignore").strip()
        if not device_id or device_id == self._device_id:
            return
        raw_name = props.get(b"name", b"")
        device_name = raw_name.decode("utf-8", errors="replace").strip() or device_id[:12]
        is_simulated = props.get(b"sim", b"0") == b"1"
        platform_family = props.get(b"plat", b"unknown").decode("ascii", errors="ignore").strip() or "unknown"

        addresses = info.parsed_scoped_addresses() or info.parsed_addresses()
        ipv4 = [a for a in addresses if "." in a]
        chosen_host = choose_best_peer_ipv4(ipv4) if ipv4 else (addresses[0] if addresses else "")
        if not chosen_host:
            return

        self._service_name_to_id[name] = device_id
        if device_id not in self._peers and len(self._peers) >= self._max_peers:
            oldest_id = min(self._peers, key=lambda k: self._peers[k].last_seen_monotonic)
            self._peers.pop(oldest_id, None)
        self._peers[device_id] = DiscoveredPeer(
            device_id=device_id,
            device_name=device_name,
            host=chosen_host,
            port=int(info.port),
            last_seen_monotonic=time.monotonic(),
            is_simulated=is_simulated,
            platform_family=platform_family,
        )
        self._logger.debug(
            "mDNS discovered candidate %s (%s) at %s:%d",
            device_name,
            device_id[:12],
            chosen_host,
            info.port,
            extra={"stage": "discovery"},
        )
        if self._on_peers_updated is not None:
            self._on_peers_updated(self.discovered_peers())

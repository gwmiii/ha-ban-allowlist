"""Reading, matching and lifting Home Assistant's IP bans.

Home Assistant has no public API for this, so everything that touches its internals is in this file and in the one
method the integration wraps (see __init__.py). `supported()` checks that those internals still look as expected.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterable
import inspect
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address, ip_network
from itertools import islice
import logging
from typing import Any

from homeassistant.components import persistent_notification
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_ADDRESS
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.util import yaml as yaml_util
from homeassistant.util.file import write_utf8_file_atomic

from .const import HOME_NETWORKS, LOCK, MIN_PREFIX, NOTICE_FILE, SUBENTRY_DEVICE, UNSAVED

try:
    from homeassistant.components.http.ban import (
        KEY_BAN_MANAGER,
        KEY_FAILED_LOGIN_ATTEMPTS,
        KEY_LOGIN_THRESHOLD,
        NOTIFICATION_ID_BAN,
    )
except ImportError:  # a future Home Assistant moved or renamed them
    KEY_BAN_MANAGER = None  # type: ignore[assignment]

_LOGGER = logging.getLogger(__name__)

type Address = IPv4Address | IPv6Address
type Network = IPv4Network | IPv6Network


def bans_enabled(hass: HomeAssistant) -> bool:
    """Is Home Assistant's own IP ban feature on? (http: ip_ban_enabled and login_attempts_threshold)."""
    app = hass.http.app
    return KEY_BAN_MANAGER is not None and KEY_BAN_MANAGER in app and app.get(KEY_LOGIN_THRESHOLD, -1) >= 1


def supported(hass: HomeAssistant) -> bool:
    """Do the internals this integration relies on still exist?"""
    if KEY_BAN_MANAGER is None:
        return False
    if (manager := hass.http.app.get(KEY_BAN_MANAGER)) is None:
        return True  # bans are simply switched off
    add_ban = getattr(type(manager), "async_add_ban", None)  # the class: another integration may wrap it too
    return (
        inspect.iscoroutinefunction(add_ban)
        and [*inspect.signature(add_ban).parameters] == ["self", "remote_addr"]  # or our guard could make every ban fail
        and isinstance(getattr(manager, "ip_bans_lookup", None), dict)
        and isinstance(getattr(manager, "path", None), str)
        and KEY_FAILED_LOGIN_ATTEMPTS in hass.http.app
    )


def normalize(text: str) -> str:
    """Return the canonical form of an address or network.

    Raises ValueError: 'too_wide' when it covers too much, 'host_bits' for 192.168.1.20/24, which could mean that one
    device or its whole network. Guessing would quietly protect 256 addresses instead of one.
    """
    if "%" in text:
        raise ValueError("an address with an interface name can't be matched")
    if "/" not in text:
        return str(_unmap(ip_address(text)))
    net = ip_network(text, strict=False)
    if ip_address(text.split("/")[0]) != net.network_address:
        raise ValueError("host_bits")
    if net.version == 6 and net.prefixlen >= 96 and (v4 := net.network_address.ipv4_mapped):
        return normalize(f"{v4}/{net.prefixlen - 96}")
    if net.prefixlen < MIN_PREFIX[net.version]:
        raise ValueError("too_wide")
    return str(net.network_address) if net.num_addresses == 1 else str(net)


def _unmap(addr: Address) -> Address:
    """::ffff:192.168.1.5 is 192.168.1.5."""
    return getattr(addr, "ipv4_mapped", None) or addr


_HOME = [ip_network(n) for n in HOME_NETWORKS]
_OWN: list[Network] = []  # the network Home Assistant itself is in, when that is an unusual one


def set_own_networks(nets: list[Network]) -> None:
    """Some homes use 172.17 to 172.31. Found out at every start."""
    _OWN[:] = nets


def is_home(item: str) -> bool:
    """Is this address, or this whole network, one that home networks use?"""
    net = ip_network(normalize(item.split("%")[0]))
    return any(net.version == home.version and net.subnet_of(home) for home in (*_HOME, *_OWN))


def networks(items: Iterable[str]) -> list[Network]:
    """The list as networks; a single address is a network of one."""
    return [ip_network(item) for item in items]


def matches(addr: Address, nets: list[Network]) -> bool:
    """Is this address on the list?"""
    addr = _unmap(addr)
    return any(addr.version == net.version and addr in net for net in nets)


def sort_key(item: str) -> tuple[int, int, int]:
    """Numeric order, IPv4 first."""
    net = ip_network(item.split("%")[0])  # a link-local address Home Assistant banned can carry %eth0
    return (net.version, int(net.network_address), net.prefixlen)


def allowed(entry: ConfigEntry) -> dict[str, str]:
    """The protected devices and networks: {address: name}."""
    return {
        sub.data[CONF_ADDRESS]: sub.title
        for sub in entry.subentries.values()
        if sub.subentry_type == SUBENTRY_DEVICE
    }


def current_bans(hass: HomeAssistant) -> list[str]:
    """Every address Home Assistant is refusing right now."""
    if KEY_BAN_MANAGER is None or (manager := hass.http.app.get(KEY_BAN_MANAGER)) is None:
        return []
    return [str(ip) for ip in sorted(manager.ip_bans_lookup, key=lambda ip: (ip.version, int(ip)))]  # can be thousands


def ban_count(hass: HomeAssistant) -> int:
    """How many there are."""
    manager = None if KEY_BAN_MANAGER is None else hass.http.app.get(KEY_BAN_MANAGER)
    return len(manager.ip_bans_lookup) if manager else 0


def latest_bans(hass: HomeAssistant, most: int) -> list[str]:
    """The latest ones. This runs at every ban, so its cost must not grow with the number a stranger can cause."""
    if KEY_BAN_MANAGER is None or (manager := hass.http.app.get(KEY_BAN_MANAGER)) is None:
        return []
    return [str(ip) for ip in sorted(islice(reversed(manager.ip_bans_lookup), most), key=lambda ip: (ip.version, int(ip)))]


_SHARED = ip_network("100.64.0.0/10")  # Tailscale, and some internet providers


def _nearby(addr: Address) -> bool:
    """Not from the internet: a home network, a VPN, a container, or this machine."""
    addr = _unmap(addr)
    return addr.is_private or addr.is_loopback or addr.is_link_local or (addr.version == 4 and addr in _SHARED)


def pickable(hass: HomeAssistant, most: int) -> list[str]:
    """The blocked ones to choose from: every nearby one, and the latest of the others, as a stranger can cause thousands."""
    if KEY_BAN_MANAGER is None or (manager := hass.http.app.get(KEY_BAN_MANAGER)) is None:
        return []
    near, far = [], []
    for ip in reversed(manager.ip_bans_lookup):
        (near if _nearby(ip) else far).append(ip)
    return [str(ip) for ip in sorted((*near, *far[:most]), key=lambda ip: (ip.version, int(ip)))]


def file_lock(hass: HomeAssistant) -> asyncio.Lock:
    """Home Assistant appends to ip_bans.yaml while we rewrite it: one at a time, or a new ban could be lost."""
    return hass.data.setdefault(LOCK, asyncio.Lock())


def _drop_from_file(path: str, nets: list[Network]) -> set[str] | None:
    """Remove matching addresses from ip_bans.yaml; returns the ones removed, or None when that failed."""
    try:
        return _rewrite(path, nets)
    except FileNotFoundError:
        return set()
    except (HomeAssistantError, OSError) as err:
        _LOGGER.error("Could not update %s, so a lifted ban may come back after a restart: %s", path, err)
        return None


def _rewrite(path: str, nets: list[Network]) -> set[str]:
    bans: Any = yaml_util.load_yaml(path)
    if not isinstance(bans, dict):
        return set()
    gone = set()
    for ip in list(bans):
        try:
            if matches(ip_address(str(ip)), nets):
                del bans[ip]
                gone.add(str(ip))
        except ValueError:
            continue  # not ours to repair
    if gone:
        write_utf8_file_atomic(path, yaml_util.dump(bans) if bans else "")
    return gone


def _still_in_file(path: str, ips: set[str]) -> set[str]:
    """Which of these would be blocked again after a restart?"""
    try:
        bans = yaml_util.load_yaml(path)
    except FileNotFoundError:
        return set()
    except (HomeAssistantError, OSError):
        return ips
    return ips & {str(ip) for ip in bans} if isinstance(bans, dict) else set()


async def async_lift(hass: HomeAssistant, nets: list[Network]) -> list[str]:
    """Unban now. Home Assistant checks its in-memory list on every request and reads the file only at startup: do both."""
    if not nets or KEY_BAN_MANAGER is None or (manager := hass.http.app.get(KEY_BAN_MANAGER)) is None:
        return []
    nets = list(nets)  # the caller's list can change while the file is being written
    lifted = {ip for ip in manager.ip_bans_lookup if matches(ip, nets)}
    for ip in lifted:
        del manager.ip_bans_lookup[ip]
    attempts = hass.http.app[KEY_FAILED_LOGIN_ATTEMPTS]
    for ip in [ip for ip in attempts if matches(ip, nets)]:
        del attempts[ip]
    unsaved: set[str] = hass.data.setdefault(UNSAVED, set())
    async with file_lock(hass):
        in_file = await hass.async_add_executor_job(_drop_from_file, manager.path, nets)
        if in_file is None:
            unsaved |= {str(ip) for ip in lifted}
        elif unsaved:
            unsaved &= await hass.async_add_executor_job(_still_in_file, manager.path, set(unsaved))
    if unsaved:
        persistent_notification.async_create(
            hass,
            f"{', '.join(sorted(unsaved, key=sort_key))} can log in again for now, but "
            f"`{manager.path}` couldn't be changed. The block comes back when Home Assistant restarts.\n\n"
            "Check that the file isn't damaged or read-only. The Home Assistant log has the details.",
            "A block will come back after a restart",
            NOTICE_FILE,
        )
    else:
        persistent_notification.async_dismiss(hass, NOTICE_FILE)
    in_file = in_file or set()
    out = {str(ip) for ip in lifted} | in_file
    if out and not manager.ip_bans_lookup:
        persistent_notification.async_dismiss(hass, NOTIFICATION_ID_BAN)
    return sorted(out, key=sort_key)

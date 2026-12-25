"""Which addresses does Home Assistant already have a name for?"""

from __future__ import annotations

from ipaddress import IPv4Network, ip_address, ip_network

from homeassistant.components import network
from homeassistant.core import HomeAssistant
from homeassistant.helpers.http import current_request

from .bans import normalize

TRACKER = "device_tracker"
# Any of these means something sits between the person and Home Assistant, so the address we see may be that something's.
FORWARDED = ("Forwarded", "X-Forwarded-For", "X-Real-IP", "CF-Connecting-IP", "True-Client-IP", "Via")


def _private(text: object) -> str | None:
    """A usable home address in its canonical form, or None."""
    try:
        addr = ip_address(normalize(str(text)))
    except ValueError:
        return None
    if addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast:
        return None
    return str(addr) if addr.is_private else None


def devices(hass: HomeAssistant) -> dict[str, str]:
    """{address: name} from every device tracker that reports a home address."""
    out: dict[str, str] = {}
    for state in hass.states.async_all(TRACKER):
        if (ip := _private(state.attributes.get("ip"))) and ip not in out:
            out[ip] = state.name
    return out


def this_device() -> str | None:
    """The address the person setting this up is using now. None away from home, or behind a proxy or cloud link.

    Protecting a proxy would protect everyone who comes in through it, so never guess.
    """
    request = current_request.get()
    if request is None or not request.remote or any(name in request.headers for name in FORWARDED):
        return None
    return _private(request.remote)


async def home_network(hass: HomeAssistant) -> str | None:
    """The network Home Assistant's main connection is in."""
    for adapter in await network.async_get_adapters(hass):
        if not (adapter["enabled"] and adapter["default"]):
            continue
        for ip in adapter["ipv4"]:
            net = ip_network(f"{ip['address']}/{ip['network_prefix']}", strict=False)
            if isinstance(net, IPv4Network) and net.is_private and not net.is_loopback and 16 <= net.prefixlen <= 30:
                return str(net)
    return None


def name_for(hass: HomeAssistant, address: str, protected: dict[str, str]) -> str | None:
    """The name of an address, from our own list first."""
    return protected.get(address) or devices(hass).get(address)

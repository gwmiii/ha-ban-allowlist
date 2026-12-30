"""Which addresses does Home Assistant already have a name for?"""

from __future__ import annotations

from collections.abc import Callable
from ipaddress import IPv4Address, IPv4Network, ip_address, ip_network
from pathlib import Path

from homeassistant.components import network
from homeassistant.const import STATE_HOME
from homeassistant.core import HomeAssistant
from homeassistant.helpers.http import current_request

from .bans import is_home, normalize, set_own_networks

TRACKER = "device_tracker"
DOCKERLIKE = ip_network("172.16.0.0/12")
# Any of these means something sits between the person and Home Assistant, so the address we see may be that something's.
FORWARDED = ("Forwarded", "X-Forwarded-For", "X-Real-IP", "CF-Connecting-IP", "True-Client-IP", "Via")


def _private(text: object) -> str | None:
    """A usable home address in its canonical form, or None."""
    try:
        addr = ip_address(normalize(str(text)))
    except ValueError:
        return None
    return str(addr) if is_home(str(addr)) else None


def devices(hass: HomeAssistant) -> dict[str, str]:
    """{address: name} from every device tracker that reports a home address."""
    return {ip: name for ip, (name, _) in _trackers(hass).items()}


def _trackers(hass: HomeAssistant) -> dict[str, tuple[str, bool]]:
    """{address: (name, is it home?)}. One that is home wins: one that left may still report an address it lost."""
    out: dict[str, tuple[str, bool]] = {}
    for state in hass.states.async_all(TRACKER):
        home = state.state == STATE_HOME
        if (ip := _private(state.attributes.get("ip"))) and (ip not in out or (home and not out[ip][1])):
            out[ip] = (state.name, home)
    return out


def _gateways(path: str = "/proc/net/route") -> set[str]:
    """The addresses of the routers. Empty where that can't be read, as on macOS."""
    out = set()
    try:
        for line in Path(path).read_text(encoding="ascii").splitlines()[1:]:
            _, destination, gateway, *_ = line.split()
            if destination == "00000000" and gateway != "00000000":
                out.add(str(IPv4Address(bytes.fromhex(gateway)[::-1])))
    except (OSError, ValueError):
        pass
    return out


async def _proxies(hass: HomeAssistant) -> set[str]:
    """The single addresses under trusted proxies in the web server settings. Internal to Home Assistant, so expect surprises."""
    try:
        from homeassistant.components.http.config import async_get_and_load_store  # noqa: PLC0415

        store = await async_get_and_load_store(hass)
        found = [p for conf in (store.stable, store.pending) if conf for p in conf.get("trusted_proxies") or []]
        return {normalize(str(p)) for p in found if ip_network(str(p)).num_addresses == 1}
    except Exception:  # noqa: BLE001 - this only decides whether to show an extra warning
        return set()


async def shared(hass: HomeAssistant) -> set[str]:
    """Addresses that can stand for many visitors: the router, a proxy, and Home Assistant's own machine."""
    own = {
        ip["address"].split("%")[0]
        for adapter in await network.async_get_adapters(hass)
        for ip in (*adapter["ipv4"], *adapter["ipv6"])
    }
    return own | await hass.async_add_executor_job(_gateways) | await _proxies(hass)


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
            if isinstance(net, IPv4Network) and 16 <= net.prefixlen <= 30 and is_home(str(net)):
                return str(net)
    return None


async def learn_home(hass: HomeAssistant) -> None:
    """Is Home Assistant in a private network we would take for Docker's? Docker makes /16 networks, homes hardly ever."""
    nets = [
        ip_network(f"{ip['address']}/{ip['network_prefix']}", strict=False)
        for adapter in await network.async_get_adapters(hass)
        if adapter["enabled"] and adapter["default"]
        for ip in adapter["ipv4"]
    ]
    set_own_networks([net for net in nets if net.subnet_of(DOCKERLIKE) and net.prefixlen >= 20])


def names(hass: HomeAssistant, protected: dict[str, str], sure: bool = False) -> Callable[[str], str | None]:
    """A name_for that reads the trackers only once, for a list that can be long."""
    seen = _trackers(hass)

    def find(address: str) -> str | None:
        if name := protected.get(address):
            return name
        name, home = seen.get(address, (None, False))
        if home or not name:
            return name
        return None if sure else f"maybe {name}"

    return find


def name_for(hass: HomeAssistant, address: str, protected: dict[str, str], sure: bool = False) -> str | None:
    """The name of an address, from our own list first. When that device isn't home: "maybe", or None if it must be sure."""
    return names(hass, protected, sure)(address)

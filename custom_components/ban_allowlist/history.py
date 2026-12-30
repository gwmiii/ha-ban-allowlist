"""Which addresses were blocked lately. Kept in Home Assistant's own storage, nowhere else."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
import logging

from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.storage import Store
from homeassistant.util import dt as dt_util

from .bans import is_home, normalize
from .const import DOMAIN

_LOGGER = logging.getLogger(__name__)
KEEP = timedelta(days=30)
RECENT = timedelta(days=2)
MAX_ADDRESSES = 50
MAX_TIMES = 100


@dataclass(frozen=True)
class Blocked:
    """One address and when it was blocked."""

    address: str
    name: str | None
    last: datetime
    count: int


def store(hass: HomeAssistant) -> Store[dict]:
    """Where it is kept."""
    return Store(hass, 1, f"{DOMAIN}.history")


class History:
    """The last 30 days, at most 50 addresses."""

    def __init__(self, hass: HomeAssistant) -> None:
        """Start empty."""
        self._store = store(hass)
        self._items: dict[str, dict] = {}

    async def async_load(self) -> None:
        """Read it back, leaving out anything unreadable. This is a convenience: it must never stop the protection."""
        try:
            saved = dict(await self._store.async_load() or {})
        except Exception:  # noqa: BLE001
            _LOGGER.warning("Could not read what was blocked lately, starting again with an empty list", exc_info=True)
            saved = {}
        for address, item in saved.items():
            try:
                address = normalize(address)
                times = [t for text in item["times"] if (t := dt_util.parse_datetime(text)) and t.tzinfo]
            except (ValueError, KeyError, TypeError, AttributeError):
                continue
            if times:
                times += self._items.get(address, {}).get("times", [])
                self._items[address] = {"name": item.get("name"), "times": sorted(times)}
        self._prune()

    @callback
    def add(self, address: str, name: str | None) -> None:
        """Remember a block."""
        item = self._items.setdefault(normalize(address.split("%")[0]), {"name": None, "times": []})
        item["name"] = name or item["name"]
        item["times"] = [*item["times"], dt_util.utcnow()][-MAX_TIMES:]
        self._prune()
        self._store.async_delay_save(self._data, 5)

    async def async_save(self) -> None:
        """Write now."""
        await self._store.async_save(self._data())

    def recent(self, within: timedelta = RECENT) -> list[Blocked]:
        """The addresses blocked within that time, newest first. The count is over all 30 days."""
        self._prune()
        since = dt_util.utcnow() - within
        found = [Blocked(a, i["name"], max(i["times"]), len(i["times"])) for a, i in self._items.items()]
        return sorted((b for b in found if b.last >= since), key=lambda b: b.last, reverse=True)

    def _prune(self) -> None:
        since = dt_util.utcnow() - KEEP
        for address, item in list(self._items.items()):
            item["times"] = [t for t in item["times"] if t >= since]
            if not item["times"]:
                del self._items[address]
        # strangers with many addresses must not push out the family's devices: those go last
        order = sorted(self._items, key=lambda a: (is_home(a), max(self._items[a]["times"])), reverse=True)
        for address in order[MAX_ADDRESSES:]:
            del self._items[address]

    def _data(self) -> dict:
        return {a: {"name": i["name"], "times": [t.isoformat() for t in i["times"]]} for a, i in self._items.items()}

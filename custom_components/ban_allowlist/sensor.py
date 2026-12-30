"""How many addresses are banned right now, for a dashboard card or an alert."""

from __future__ import annotations

from typing import Any

from homeassistant.components.sensor import SensorEntity, SensorStateClass
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.dispatcher import async_dispatcher_connect
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from .bans import allowed, ban_count, bans_enabled, latest_bans
from .const import MOST_LISTED, SIGNAL_CHANGED


async def async_setup_entry(
    hass: HomeAssistant, entry: ConfigEntry, async_add_entities: AddConfigEntryEntitiesCallback
) -> None:
    """Add the one sensor."""
    async_add_entities([BannedAddresses(entry)])


class BannedAddresses(SensorEntity):
    """The number of current bans; the addresses are in the attributes."""

    _attr_translation_key = "banned"
    _attr_has_entity_name = True
    _attr_should_poll = False
    _attr_state_class = SensorStateClass.MEASUREMENT
    # long lists don't fit in the database, and it has no need for the names of your devices
    _unrecorded_attributes = frozenset({"banned", "never_banned"})

    def __init__(self, entry: ConfigEntry) -> None:
        """Keep the entry: its options are the never-ban list."""
        self._entry = entry
        self._attr_unique_id = f"{entry.entry_id}_banned"

    @property
    def suggested_object_id(self) -> str:
        """No device on purpose (it would clutter the list of protected devices), so say what the id should be."""
        return "ban_allowlist_banned_ips"

    async def async_added_to_hass(self) -> None:
        """Update when a ban is added or lifted, or the list changes."""
        self.async_on_remove(async_dispatcher_connect(self.hass, SIGNAL_CHANGED, self.async_write_ha_state))

    @property
    def native_value(self) -> int | None:
        """Return the number of banned addresses. Unknown when banning is off: 0 would look like all is well."""
        return ban_count(self.hass) or (0 if bans_enabled(self.hass) else None)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        """Return both lists, the first with only the latest bans."""
        return {"banning_enabled": bans_enabled(self.hass), "banned": latest_bans(self.hass, MOST_LISTED), "never_banned": allowed(self._entry)}

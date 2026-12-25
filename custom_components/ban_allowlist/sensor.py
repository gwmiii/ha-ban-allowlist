"""How many addresses are banned right now, for a dashboard card or an alert."""

from __future__ import annotations

from typing import Any

from homeassistant.components.sensor import SensorEntity, SensorStateClass
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.dispatcher import async_dispatcher_connect
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from .bans import allowed, current_bans
from .const import SIGNAL_CHANGED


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
    def native_value(self) -> int:
        """Return the number of banned addresses."""
        return len(current_bans(self.hass))

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        """Return both lists."""
        return {"banned": current_bans(self.hass), "never_banned": allowed(self._entry)}

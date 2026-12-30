"""Is Home Assistant's own IP banning on? Without it this integration has nothing to do."""

from __future__ import annotations

from homeassistant.components.binary_sensor import BinarySensorEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from .bans import bans_enabled


async def async_setup_entry(
    hass: HomeAssistant, entry: ConfigEntry, async_add_entities: AddConfigEntryEntitiesCallback
) -> None:
    """Add it."""
    async_add_entities([Banning(entry)])


class Banning(BinarySensorEntity):
    """On = Home Assistant bans. It can only change with a restart."""

    _attr_translation_key = "banning"
    _attr_has_entity_name = True
    _attr_should_poll = False
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, entry: ConfigEntry) -> None:
        """Name it."""
        self._attr_unique_id = f"{entry.entry_id}_banning"

    @property
    def suggested_object_id(self) -> str:
        """No device, so say what the id should be."""
        return "ban_allowlist_ip_banning"

    @property
    def is_on(self) -> bool:
        """Return whether bans are on."""
        return bans_enabled(self.hass)

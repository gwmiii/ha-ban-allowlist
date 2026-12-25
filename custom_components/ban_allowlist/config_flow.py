"""Settings screens for Ban Allowlist.

Every protected device is a subentry, so it has its own row on the integration page with its own edit and delete.
Configure is only for letting blocked addresses back in.
"""

from __future__ import annotations

from ipaddress import ip_address
from typing import Any

import voluptuous as vol

from homeassistant.config_entries import (
    SOURCE_RECONFIGURE,
    ConfigEntry,
    ConfigFlow,
    ConfigFlowResult,
    ConfigSubentryFlow,
    OptionsFlow,
    SubentryFlowResult,
)
from homeassistant.const import CONF_ADDRESS, CONF_NAME
from homeassistant.core import callback
from homeassistant.helpers.dispatcher import async_dispatcher_send
from homeassistant.helpers.selector import (
    BooleanSelector,
    SelectOptionDict,
    SelectSelector,
    SelectSelectorConfig,
    SelectSelectorMode,
    TextSelector,
)

from . import known, subentry
from .bans import allowed, async_lift, current_bans, matches, networks, normalize, sort_key
from .const import DOMAIN, SIGNAL_CHANGED, SUBENTRY_DEVICE, TITLE

CONF_PICK = "pick"
CONF_BLOCKED = "blocked"
CONF_PROTECT = "protect"
PICK_NETWORK = "network"
PICK_MANUAL = "manual"
THIS = "this:"


class BanAllowlistConfigFlow(ConfigFlow, domain=DOMAIN):
    """First setup: explains what it does. Devices are added afterwards, one at a time."""

    VERSION = 1
    MINOR_VERSION = 2

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Explain, then create."""
        if user_input is not None:
            return self.async_create_entry(title=TITLE, data={})
        return self.async_show_form(step_id="user")

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> OptionsFlow:
        """Configure: let blocked addresses back in."""
        return UnblockFlow()

    @classmethod
    @callback
    def async_get_supported_subentry_types(cls, config_entry: ConfigEntry) -> dict[str, type[ConfigSubentryFlow]]:
        """Add protected device."""
        return {SUBENTRY_DEVICE: ProtectFlow}


class ProtectFlow(ConfigSubentryFlow):
    """Add or edit one protected device."""

    def __init__(self) -> None:
        """Start with nothing filled in."""
        self._name = ""
        self._address = ""
        self._step = "details"
        self._warned = False  # has the network warning been on screen?

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> SubentryFlowResult:
        """Pick a device Home Assistant knows, so nobody has to look up an address."""
        have = allowed(self._get_entry())
        nets = networks(have)
        found = known.devices(self.hass)
        if user_input is not None:
            pick = user_input[CONF_PICK]
            if pick == PICK_NETWORK:
                self._address = await known.home_network(self.hass) or ""
                self._name = "Home network"
            elif pick != PICK_MANUAL:
                self._address = pick.removeprefix(THIS)
                self._name = found.get(self._address, "")
                if pick.startswith(THIS) and self._address not in found:
                    self._step = "details_this"  # nothing confirms whose address this is: ask to compare it
            return await self.async_step_details()

        options: list[SelectOptionDict] = []
        here = known.this_device()
        if here and not _covered(here, nets):
            who = f"{found[here]}, {here}" if here in found else here
            options.append(SelectOptionDict(value=THIS + here, label=f"The device I'm using now ({who})"))
        options += [
            SelectOptionDict(value=ip, label=f"{name} ({ip})")
            for ip, name in sorted(found.items(), key=lambda item: item[1].casefold())
            if ip != here and not _covered(ip, nets)
        ]
        options.append(SelectOptionDict(value=PICK_MANUAL, label="Type an address myself"))
        if (net := await known.home_network(self.hass)) and net not in have:
            options.append(SelectOptionDict(value=PICK_NETWORK, label=f"Everything on my home network ({net})"))
        return self.async_show_form(
            step_id="user",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_PICK): SelectSelector(
                        SelectSelectorConfig(options=options, mode=SelectSelectorMode.DROPDOWN)
                    )
                }
            ),
            last_step=False,
        )

    async def async_step_details(self, user_input: dict[str, Any] | None = None) -> SubentryFlowResult:
        """Confirm the name and address."""
        errors: dict[str, str] = {}
        if user_input is not None:
            address, errors = self._check(user_input)
            if not errors and ("/" not in address or self._warned):
                return self._save(address)
        # a network has its own step id, so that its warning is always seen before it is saved
        self._warned = self._warned or "/" in self._address
        step = "details_network" if "/" in self._address else self._step
        return self.async_show_form(step_id=step, data_schema=self._schema(), errors=errors)

    async_step_details_network = async_step_details
    async_step_details_this = async_step_details

    async def async_step_reconfigure(self, user_input: dict[str, Any] | None = None) -> SubentryFlowResult:
        """Edit an existing one."""
        errors: dict[str, str] = {}
        if user_input is None:
            current = self._get_reconfigure_subentry()
            self._name, self._address = current.title, current.data[CONF_ADDRESS]
            self._warned = "/" in self._address
        else:
            address, errors = self._check(user_input)
            if not errors:
                if "/" in address and not self._warned:
                    return await self.async_step_details()
                return self._save(address)
        return self.async_show_form(step_id="reconfigure", data_schema=self._schema(), errors=errors)

    def _save(self, address: str) -> SubentryFlowResult:
        if self.source == SOURCE_RECONFIGURE:
            return self.async_update_and_abort(
                self._get_entry(),
                self._get_reconfigure_subentry(),
                title=self._name,
                data={CONF_ADDRESS: address},
                unique_id=address,
            )
        return self.async_create_entry(title=self._name, data={CONF_ADDRESS: address}, unique_id=address)

    def _schema(self) -> vol.Schema:
        return vol.Schema(
            {
                vol.Optional(CONF_NAME, description={"suggested_value": self._name}): TextSelector(),
                vol.Required(CONF_ADDRESS, description={"suggested_value": self._address}): TextSelector(),
            }
        )

    def _check(self, user_input: dict[str, Any]) -> tuple[str, dict[str, str]]:
        """-> (address, form errors). Keeps what was typed for showing the form again."""
        self._address = user_input[CONF_ADDRESS].strip()
        self._name = user_input.get(CONF_NAME, "").strip() or self._address
        try:
            address = normalize(self._address)
        except ValueError as err:
            reason = str(err)
            return "", {CONF_ADDRESS: reason if reason in ("too_wide", "host_bits") else "bad_address"}
        editing = self._get_reconfigure_subentry().unique_id if self.source == SOURCE_RECONFIGURE else None
        if address != editing and address in allowed(self._get_entry()):
            return "", {CONF_ADDRESS: "duplicate"}
        return address, {}


class UnblockFlow(OptionsFlow):
    """Configure: let blocked addresses back in."""

    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Pick the ones to unblock."""
        blocked = current_bans(self.hass)
        if not blocked and not (user_input and user_input.get(CONF_BLOCKED)):
            return await self.async_step_none()
        entry = self.config_entry
        have = allowed(entry)
        errors: dict[str, str] = {}
        if user_input is not None:
            picked = [normalize(ip.split("%")[0]) for ip in user_input.get(CONF_BLOCKED, [])]
            if picked:
                names = known.devices(self.hass)
                if user_input.get(CONF_PROTECT):
                    for ip in picked:
                        if not _covered(ip, networks(allowed(entry))):
                            self.hass.config_entries.async_add_subentry(entry, subentry(ip, names.get(ip, "")))
                await async_lift(self.hass, networks(picked))
                async_dispatcher_send(self.hass, SIGNAL_CHANGED)
                return self.async_create_entry(data=dict(entry.options))
            errors[CONF_BLOCKED] = "none_selected"
        options = [
            SelectOptionDict(value=ip, label=f"{known.name_for(self.hass, ip, have) or 'Unknown device'} ({ip})")
            for ip in sorted(blocked, key=sort_key)
        ]
        return self.async_show_form(
            step_id="init",
            data_schema=vol.Schema(
                {
                    vol.Optional(CONF_BLOCKED): SelectSelector(
                        SelectSelectorConfig(options=options, multiple=True, mode=SelectSelectorMode.LIST)
                    ),
                    vol.Optional(CONF_PROTECT, default=False): BooleanSelector(),
                }
            ),
            errors=errors,
        )

    async def async_step_none(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Nothing is blocked: say so, and where the protected devices are."""
        if user_input is not None:
            return self.async_create_entry(data=dict(self.config_entry.options))
        return self.async_show_form(step_id="none")


def _covered(ip: str, nets: list) -> bool:
    """Is it protected already, by itself or through a network?"""
    return matches(ip_address(ip), nets)

"""Settings screens for Ban Allowlist.

Every protected device is a subentry, so it has its own row on the integration page with its own edit and delete.
Configure is only for letting blocked addresses back in.
"""

from __future__ import annotations

from datetime import datetime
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

from homeassistant.util import dt as dt_util

from . import known, subentry
from .bans import allowed, async_lift, bans_enabled, current_bans, is_home, matches, networks, normalize, pickable
from .const import DOMAIN, MOST_LISTED, SIGNAL_CHANGED, SUBENTRY_DEVICE, SUPPORT_URL, TITLE
from .history import KEEP, RECENT, History

CONF_PICK = "pick"
CONF_BLOCKED = "blocked"
CONF_PROTECT = "protect"
CONF_OLDER = "older"
CONF_MINE = "mine"
PICK_NETWORK = "network"
PICK_MANUAL = "manual"
THIS = "this:"
MINE = vol.Schema({vol.Required(CONF_MINE, default=False): BooleanSelector()})


class BanAllowlistConfigFlow(ConfigFlow, domain=DOMAIN):
    """First setup: explains what it does. Devices are added afterwards, one at a time."""

    VERSION = 1
    MINOR_VERSION = 2

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Explain, then create."""
        if user_input is not None:
            return self.async_create_entry(title=TITLE, data={})
        # the same screen, but with a note when Home Assistant's own banning is off
        return self.async_show_form(step_id="user" if bans_enabled(self.hass) else "user_off")

    async_step_user_off = async_step_user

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
        self._warned = ""  # the network whose warning has been on screen
        self._ready = ""  # checked, waiting for a last yes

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
                if pick.startswith(THIS):
                    self._step = "details_this"  # a router can stand in for this device, whatever its name: ask to compare
            return await self.async_step_details()

        options: list[SelectOptionDict] = []
        here = known.this_device()
        if here in await known.shared(self.hass):
            here = None  # the router or a proxy, not the device itself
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
            if not errors:
                return await self._next(address)
        return self._details(errors)

    async_step_details_network = async_step_details
    async_step_details_this = async_step_details

    def _details(self, errors: dict[str, str] | None = None) -> SubentryFlowResult:
        """The form. A network has its own step id, so that its warning is always seen before it is saved."""
        step = self._step
        if "/" in self._address:
            step = "details_network"
            try:
                self._warned = normalize(self._address)
            except ValueError:
                pass  # the form shows what is wrong with it
        return self.async_show_form(step_id=step, data_schema=self._schema(), errors=errors or {})

    async def _next(self, address: str) -> SubentryFlowResult:
        """Save, unless a warning has to be seen first."""
        if self.source == SOURCE_RECONFIGURE and address == self._get_reconfigure_subentry().unique_id:
            return self._save(address)  # only the name changed
        if "/" in address and self._warned != address:
            return self._details()
        self._ready = address
        if address in await known.shared(self.hass):
            return await self.async_step_shared()
        if not is_home(address):
            return await self.async_step_outside()
        return self._save(address)

    async def async_step_shared(self, user_input: dict[str, Any] | None = None) -> SubentryFlowResult:
        """This is the router, a proxy or this machine: many visitors can come in with its address."""
        errors: dict[str, str] = {}
        if user_input is not None:
            if user_input.get(CONF_MINE):
                return self._save(self._ready)
            errors[CONF_MINE] = "not_confirmed"
        return self.async_show_form(
            step_id="shared",
            data_schema=MINE,
            errors=errors,
            description_placeholders={"items": f"- {self._ready}"},
        )

    async def async_step_outside(self, user_input: dict[str, Any] | None = None) -> SubentryFlowResult:
        """This may be an attacker."""
        errors: dict[str, str] = {}
        if user_input is not None:
            if user_input.get(CONF_MINE):
                return self._save(self._ready)
            errors[CONF_MINE] = "not_confirmed"
        return self.async_show_form(
            step_id="outside",
            data_schema=MINE,
            errors=errors,
            description_placeholders={"items": f"- {self._ready}"},
        )

    async def async_step_reconfigure(self, user_input: dict[str, Any] | None = None) -> SubentryFlowResult:
        """Edit an existing one."""
        errors: dict[str, str] = {}
        if user_input is None:
            current = self._get_reconfigure_subentry()
            self._name, self._address = current.title, current.data[CONF_ADDRESS]
        else:
            address, errors = self._check(user_input)
            if not errors:
                return await self._next(address)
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
    """Configure: let blocked addresses back in, and see what was blocked lately."""

    def __init__(self) -> None:
        """Nothing chosen yet."""
        self._picked: list[str] = []
        self._listed = False  # was there something to choose on the last screen?
        self._older = False
        self._shared: set[str] = set()  # the picked ones that can stand for many visitors

    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """What can be done; says so first when banning is off."""
        if not bans_enabled(self.hass):
            return self.async_show_menu(step_id="off", menu_options=["blocked", "recent"])
        return self.async_show_menu(step_id="init", menu_options=["blocked", "recent", "coffee"])

    async_step_off = async_step_init

    async def async_step_coffee(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """A link to support the plugin. Nothing is contacted unless the link is tapped; the button goes back."""
        if user_input is not None:
            return await self.async_step_init()
        return self.async_show_form(step_id="coffee", description_placeholders={"link": SUPPORT_URL})

    async def async_step_blocked(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Pick the ones to unblock."""
        blocked = current_bans(self.hass)
        if not blocked and not (user_input and user_input.get(CONF_BLOCKED)):
            return await self.async_step_none()
        errors: dict[str, str] = {}
        if user_input is not None:
            if picked := _clean(user_input.get(CONF_BLOCKED)):
                if user_input.get(CONF_PROTECT):
                    return await self._protect(picked)
                return await self._finish(picked)
            errors[CONF_BLOCKED] = "none_selected"
        name = known.names(self.hass, allowed(self.config_entry))
        shown = pickable(self.hass, MOST_LISTED)
        options = [
            SelectOptionDict(value=ip, label=_who(name(ip), ip))
            for ip in shown
        ]
        more = (
            f"\n\n{len(blocked)} addresses are blocked. This list has the ones from your home network, and the newest {MOST_LISTED} from the "
            "internet. The others are in `ip_bans.yaml`. To let one of them in, add it as a protected device: it then won't be blocked again."
            if len(shown) < len(blocked)
            else ""
        )
        return self.async_show_form(
            step_id="blocked",
            data_schema=vol.Schema(
                {
                    vol.Optional(CONF_BLOCKED): _list(options),
                    vol.Optional(CONF_PROTECT, default=False): BooleanSelector(),
                }
            ),
            errors=errors,
            description_placeholders={"more": more},
        )

    async def async_step_recent(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """What was blocked in the last two days, or 30 when asked, to protect it from now on."""
        errors: dict[str, str] = {}
        if user_input is not None:
            if picked := _clean(user_input.get(CONF_BLOCKED)):
                return await self._protect(picked)
            if self._listed and bool(user_input.get(CONF_OLDER)) == self._older:
                errors["base"] = "none_selected"
            self._older = bool(user_input.get(CONF_OLDER))
        older = self._older
        entry = self.config_entry
        nets = networks(allowed(entry))
        past: History | None = getattr(entry, "runtime_data", None)
        found = [b for b in (past.recent(KEEP) if past else []) if not _covered(b.address, nets)]
        if not found:
            return self.async_show_form(step_id="recent_none")
        since = dt_util.utcnow() - RECENT
        name, sure = known.names(self.hass, {}), known.names(self.hass, {}, sure=True)
        now_blocked = set(_clean(current_bans(self.hass)))
        options = [
            SelectOptionDict(
                value=b.address,
                label=_who(sure(b.address) or b.name or name(b.address), b.address)
                + f" - {_when(b.last)}{f', {b.count} times in 30 days' if b.count > 1 else ''}"
                + (", still blocked" if b.address in now_blocked else ""),
            )
            for b in found
            if older or b.last >= since
        ]
        fields: dict[vol.Marker, Any] = {vol.Optional(CONF_BLOCKED): _list(options)} if options else {}
        fields[vol.Optional(CONF_OLDER, default=older)] = BooleanSelector()
        self._listed = bool(options)
        step = "recent_older" if older else "recent" if options else "recent_quiet"
        return self.async_show_form(step_id=step, data_schema=vol.Schema(fields), errors=errors)

    async_step_recent_older = async_step_recent
    async_step_recent_quiet = async_step_recent

    async def async_step_recent_none(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Nothing was blocked: close."""
        return self.async_create_entry(data=dict(self.config_entry.options))

    async def _protect(self, picked: list[str]) -> ConfigFlowResult:
        """Protect them, after an extra question when one isn't from the home network or can stand for many visitors."""
        self._picked = picked
        self._shared = await known.shared(self.hass) & set(picked)
        if self._shared:
            return await self.async_step_shared()
        return await self._protect_outside()

    async def _protect_outside(self) -> ConfigFlowResult:
        if self._outside():
            return await self.async_step_outside()
        return await self._finish(self._picked, protect=True)

    def _outside(self) -> list[str]:
        return [ip for ip in self._picked if not is_home(ip) and ip not in self._shared]

    async def async_step_shared(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """This is the router, a proxy or this machine: many visitors can come in with its address."""
        errors: dict[str, str] = {}
        if user_input is not None:
            if user_input.get(CONF_MINE):
                return await self._protect_outside()
            errors[CONF_MINE] = "not_confirmed"
        return self.async_show_form(
            step_id="shared",
            data_schema=MINE,
            errors=errors,
            description_placeholders={"items": "\n".join(f"- {ip}" for ip in self._picked if ip in self._shared)},
        )

    async def async_step_outside(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """This may be an attacker."""
        errors: dict[str, str] = {}
        if user_input is not None:
            if user_input.get(CONF_MINE):
                return await self._finish(self._picked, protect=True)
            errors[CONF_MINE] = "not_confirmed"
        return self.async_show_form(
            step_id="outside",
            data_schema=MINE,
            errors=errors,
            description_placeholders={"items": "\n".join(f"- {ip}" for ip in self._outside())},
        )

    async def _finish(self, picked: list[str], protect: bool = False) -> ConfigFlowResult:
        entry = self.config_entry
        if protect:
            past: History | None = getattr(entry, "runtime_data", None)
            names = {b.address: b.name for b in (past.recent(KEEP) if past else []) if b.name}
            for ip in picked:
                if not _covered(ip, networks(allowed(entry))):
                    name = known.name_for(self.hass, ip, {}, sure=True) or names.get(ip, "")
                    self.hass.config_entries.async_add_subentry(entry, subentry(ip, name))
        await async_lift(self.hass, networks(picked))
        async_dispatcher_send(self.hass, SIGNAL_CHANGED)
        return self.async_create_entry(data=dict(entry.options))

    async def async_step_none(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Nothing is blocked: say so, and where the protected devices are."""
        if user_input is not None:
            return self.async_create_entry(data=dict(self.config_entry.options))
        return self.async_show_form(step_id="none")


def _clean(items: list[str] | None) -> list[str]:
    return [normalize(ip.split("%")[0]) for ip in items or []]


def _list(options: list[SelectOptionDict]) -> SelectSelector:
    return SelectSelector(SelectSelectorConfig(options=options, multiple=True, mode=SelectSelectorMode.LIST))


def _who(name: str | None, address: str) -> str:
    if is_home(address):
        return f"{name or 'Unknown device'} ({address})"
    where = "MAYBE not on your home network" if ":" in address else "NOT on your home network"  # home IPv6 looks the same
    return f"{where}{f', {name}' if name else ''} ({address})"


def _when(when: datetime) -> str:
    local, today = dt_util.as_local(when), dt_util.now().date()
    days = (today - local.date()).days
    day = "today" if days == 0 else "yesterday" if days == 1 else f"{local:%b} {local.day}"
    return f"{day} {local.hour % 12 or 12}:{local:%M %p}"


def _covered(ip: str, nets: list) -> bool:
    """Is it protected already, by itself or through a network?"""
    return matches(ip_address(ip), nets)

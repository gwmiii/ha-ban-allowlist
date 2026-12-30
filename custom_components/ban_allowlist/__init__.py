"""Ban Allowlist: addresses Home Assistant never IP-bans.

With `ip_ban_enabled` on, Home Assistant blocks an address after too many failed logins. A phone whose app retries an
expired login gets itself banned that way, and then its owner is locked out at home. Bans are held in memory and
ip_bans.yaml is only read at startup, so editing that file unbans nobody until a restart. This integration steps in at
the moment Home Assistant would add a ban, and can lift existing ones at once.

Failed logins from a listed address are still logged by Home Assistant. Only the ban is skipped.
"""

from __future__ import annotations

from ipaddress import IPv4Address, IPv6Address, ip_address
import logging
import re
from types import MappingProxyType

from homeassistant.components import persistent_notification
from homeassistant.config_entries import ConfigEntry, ConfigSubentry
from homeassistant.const import CONF_ADDRESS, EVENT_HOMEASSISTANT_STARTED, Platform
from homeassistant.core import Event, HomeAssistant, callback
from homeassistant.exceptions import ConfigEntryError
from homeassistant.helpers import device_registry as dr, entity_registry as er, issue_registry as ir
from homeassistant.helpers.dispatcher import async_dispatcher_connect, async_dispatcher_send

from . import bans, history, known
from .const import (
    CONF_OLD_LIST,
    DOMAIN,
    EVENT_BANNED,
    EVENT_PREVENTED,
    ISSUE_BANS_OFF,
    ISSUE_LEFT_OUT,
    ISSUE_UNSUPPORTED,
    NOTICE_BLOCKED,
    NOTICE_FILE,
    SIGNAL_CHANGED,
    SUBENTRY_DEVICE,
    TOLD,
)

_LOGGER = logging.getLogger(__name__)
PLATFORMS = [Platform.BINARY_SENSOR, Platform.SENSOR]
HA_BAN_TITLE = "Banning IP address"
MOST_TOLD = 10  # addresses named in one notice


def _issue(hass: HomeAssistant, issue: str, active: bool, severity: ir.IssueSeverity) -> None:
    """Show or clear a notice under Settings > Repairs."""
    if active:
        ir.async_create_issue(hass, DOMAIN, issue, is_fixable=False, severity=severity, translation_key=issue)
    else:
        ir.async_delete_issue(hass, DOMAIN, issue)


def subentry(address: str, name: str) -> ConfigSubentry:
    """One protected device or network."""
    return ConfigSubentry(
        data=MappingProxyType({CONF_ADDRESS: address}),
        subentry_type=SUBENTRY_DEVICE,
        title=name or address,
        unique_id=address,
    )


async def async_migrate_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Give every line of the old list its own row. Only the minor version changes, so going back to 3.x still works."""
    if entry.version > 1:
        return False
    if entry.minor_version < 2:
        have = bans.allowed(entry)
        left_out = []
        for address, name in (entry.options.get(CONF_OLD_LIST) or {}).items():
            try:
                address = bans.normalize(address)
            except ValueError:
                left_out.append(f"{address} {name}".strip())
                continue
            if address not in have:
                hass.config_entries.async_add_subentry(entry, subentry(address, name))
                have[address] = name
        if left_out:
            ir.async_create_issue(
                hass,
                DOMAIN,
                ISSUE_LEFT_OUT,
                is_fixable=False,
                is_persistent=True,  # this runs only once
                severity=ir.IssueSeverity.WARNING,
                translation_key=ISSUE_LEFT_OUT,
                translation_placeholders={"items": "\n".join(f"- {item}" for item in left_out)},
            )
        hass.config_entries.async_update_entry(entry, minor_version=2)
    return True


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Put the guard in front of Home Assistant's ban."""
    ok = bans.supported(hass)
    _issue(hass, ISSUE_UNSUPPORTED, not ok, ir.IssueSeverity.ERROR)
    if not ok:
        raise ConfigEntryError(translation_domain=DOMAIN, translation_key=ISSUE_UNSUPPORTED)
    entry.runtime_data = past = history.History(hass)
    await past.async_load()
    await known.learn_home(hass)
    _issue(hass, ISSUE_BANS_OFF, not bans.bans_enabled(hass), ir.IssueSeverity.WARNING)

    devices, entities = dr.async_get(hass), er.async_get(hass)
    for device in dr.async_entries_for_config_entry(devices, entry.entry_id):  # 3.0 made one; it only clutters the page
        for item in er.async_entries_for_device(entities, device.id, include_disabled_entities=True):
            entities.async_update_entity(item.entity_id, device_id=None)  # or the sensor would be removed with it
        devices.async_remove_device(device.id)
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    app = hass.http.app
    if bans.KEY_BAN_MANAGER not in app:  # nobody is blocked. Without a limit, earlier bans still count, so carry on

        async def show_list(_hass: HomeAssistant, _entry: ConfigEntry) -> None:
            async_dispatcher_send(hass, SIGNAL_CHANGED)

        entry.async_on_unload(entry.add_update_listener(show_list))
        return True
    manager = app[bans.KEY_BAN_MANAGER]
    nets = bans.networks(bans.allowed(entry))
    original_add_ban = manager.async_add_ban
    active = True
    told: dict[bans.Address, None] = hass.data.setdefault(TOLD, {})  # in the order they were blocked

    @callback
    def tell(address: bans.Address | None = None) -> None:
        """One notice of our own for everyone blocked since it was last closed, without those let back in."""
        before = len(told)
        for ip in [ip for ip in told if ip not in manager.ip_bans_lookup]:
            del told[ip]
        changed = len(told) != before
        if address and address in manager.ip_bans_lookup:
            told.pop(address, None)
            told[address] = None
            changed = True
        if told and changed:
            _tell_blocked(hass, entry, [str(ip) for ip in list(told)[-MOST_TOLD:]], len(told))
        elif before and not told:
            persistent_notification.async_dismiss(hass, NOTICE_BLOCKED)

    entry.async_on_unload(async_dispatcher_connect(hass, SIGNAL_CHANGED, tell))

    @callback
    def fix_notice(change: persistent_notification.UpdateType, notes: dict) -> None:
        """Home Assistant posts "Banning IP address" after our guard returns.

        If the address it names isn't banned, the notice is false: remove it. If it is, ours says who it is and how to
        undo it. Ours has its own id, or the next one from Home Assistant would replace it.
        """
        if change is persistent_notification.UpdateType.REMOVED and NOTICE_BLOCKED in notes:
            told.clear()
        note = notes.get(bans.NOTIFICATION_ID_BAN)
        if note is None or change is persistent_notification.UpdateType.REMOVED or note["title"] != HA_BAN_TITLE:
            return
        try:
            addr = ip_address(note["message"].split()[-1].rstrip("."))
        except (IndexError, ValueError):
            return
        if addr in manager.ip_bans_lookup:
            hass.loop.call_soon(tell, addr)
        hass.loop.call_soon(persistent_notification.async_dismiss, hass, bans.NOTIFICATION_ID_BAN)

    entry.async_on_unload(persistent_notification.async_register_callback(hass, fix_notice))

    def report(remote_addr: bans.Address) -> None:
        """A new ban: remember it and tell the sensor and automations."""
        name = known.name_for(hass, str(remote_addr), bans.allowed(entry), sure=True)
        past.add(str(remote_addr), name)
        async_dispatcher_send(hass, SIGNAL_CHANGED)
        hass.bus.async_fire(EVENT_BANNED, {"ip": str(remote_addr), "name": name})

    async def guarded_add_ban(remote_addr: bans.Address) -> object:
        if not active or not isinstance(remote_addr, (IPv4Address, IPv6Address)):
            # unloaded, but another wrapper still calls us; or something we don't know: never stand in the way of a ban
            return await original_add_ban(remote_addr)
        if not bans.matches(remote_addr, nets):
            async with bans.file_lock(hass):
                # look again: it may have been protected while we waited for the lock
                if not active or not bans.matches(remote_addr, nets):
                    new = remote_addr not in manager.ip_bans_lookup
                    try:
                        return await original_add_ban(remote_addr)
                    finally:  # when saving fails, 2026.10 raises, but the address is banned all the same
                        if new and active and remote_addr in manager.ip_bans_lookup:
                            report(remote_addr)
        attempts = app[bans.KEY_FAILED_LOGIN_ATTEMPTS].pop(remote_addr, 0)
        _LOGGER.warning(
            "Not banning %s after %s failed logins, it is on the allowlist. The 'Login attempt or request with invalid "
            "authentication' warnings around this one show the URL and app that failed",
            remote_addr,
            attempts,
        )
        name = known.name_for(hass, str(remote_addr), bans.allowed(entry), sure=True) or str(remote_addr)
        persistent_notification.async_create(
            hass,
            f"It used a wrong or old login {attempts} times. It's one of your protected devices, so it was **not** blocked.\n\n"
            "This is usually an app that needs you to log out and back in. If you don't know why it happens, remove it from "
            "your protected devices until you do: while it's protected, it can keep guessing passwords.\n\n"
            f"Address: {remote_addr}. The Home Assistant log shows which app it was.",
            f"{name} keeps failing to log in",
            f"{DOMAIN}_{remote_addr}",
        )
        hass.bus.async_fire(EVENT_PREVENTED, {"ip": str(remote_addr), "attempts": attempts})

    manager.async_add_ban = guarded_add_ban

    def restore() -> None:
        nonlocal active
        active = False
        if manager.async_add_ban is guarded_add_ban:  # leave it alone if something else wrapped it after us
            manager.async_add_ban = original_add_ban

    entry.async_on_unload(restore)

    async def lift_listed(_event: Event | None = None) -> None:
        if lifted := await bans.async_lift(hass, nets):
            _LOGGER.info("Lifted existing ban for %s", ", ".join(lifted))
        async_dispatcher_send(hass, SIGNAL_CHANGED)

    async def options_changed(_hass: HomeAssistant, changed: ConfigEntry) -> None:
        nets[:] = bans.networks(bans.allowed(changed))  # in place: the guard reads this list
        await lift_listed()

    entry.async_on_unload(entry.add_update_listener(options_changed))
    # Home Assistant loads its saved bans when the web server starts, which is after this during a normal start.
    if hass.is_running:
        await lift_listed()
    else:
        entry.async_on_unload(_once_started(hass, lift_listed))
    return True


def _plain(name: str) -> str:
    """A device picks its own name: don't let it become a link or a picture in our notifications. (Titles are shown as they are.)"""
    return re.sub(r"([\\`*_\[\]<>()#!|~])", r"\\\1", name)


@callback
def _tell_blocked(hass: HomeAssistant, entry: ConfigEntry, addresses: list[str], total: int) -> None:
    """Say who was blocked and how to undo it. Only the latest are named: there can be thousands."""
    find = known.names(hass, bans.allowed(entry))
    names = {ip: find(ip) or "" for ip in addresses}
    how = (
        "open [Ban Allowlist](/config/integrations/integration/ban_allowlist), tap **Configure**, then "
        "**Let a blocked device back in**.\n\n"
    )
    if total == 1:
        ip, name = addresses[0], names[addresses[0]]
        title = f"{name[0].upper()}{name[1:]} was blocked" if name else "An unknown device was blocked"
        text = (
            f"{ip} got the login wrong too many times, so Home Assistant blocked it.\n\n"
            f"**If it's yours:** {how}**If you don't recognize it,** leave it blocked."
        )
    else:
        title = f"{total} devices were blocked"
        lines = [f"- {_plain(names[ip]) or 'Unknown device'} ({ip})" for ip in reversed(addresses)]
        if (more := total - len(addresses)) > 0:
            lines.append(f"- and {more} more")
        text = (
            "These got the login wrong too many times, so Home Assistant blocked them:\n\n" + "\n".join(lines) + "\n\n"
            f"**If one is yours:** {how}**If you don't recognize them,** leave them blocked."
        )
    persistent_notification.async_create(hass, text, title, NOTICE_BLOCKED)


def _once_started(hass: HomeAssistant, action):
    """Run action after startup; the returned cancel is safe to call afterwards too."""
    done = False

    async def run(event: Event) -> None:
        nonlocal done
        done = True
        await action(event)

    unsub = hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STARTED, run)

    def cancel() -> None:
        if not done:
            unsub()

    return cancel


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Take the guard away again."""
    if unloaded := await hass.config_entries.async_unload_platforms(entry, PLATFORMS):
        await entry.runtime_data.async_save()
    return unloaded


async def async_remove_entry(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Leave nothing behind."""
    await history.store(hass).async_remove()
    hass.data.pop(TOLD, None)
    for notice in (NOTICE_BLOCKED, NOTICE_FILE):
        persistent_notification.async_dismiss(hass, notice)
    for issue in (ISSUE_BANS_OFF, ISSUE_LEFT_OUT, ISSUE_UNSUPPORTED):
        ir.async_delete_issue(hass, DOMAIN, issue)

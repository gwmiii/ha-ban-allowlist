"""Ban Allowlist against the real Home Assistant web server: the requests below come from 127.0.0.1."""

import asyncio
from ipaddress import ip_address
from pathlib import Path
import time
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from pytest_homeassistant_custom_component.common import MockConfigEntry, async_capture_events

from custom_components.ban_allowlist import bans, history, known, subentry
from custom_components.ban_allowlist.const import DOMAIN
from homeassistant.components import persistent_notification as pn
from homeassistant.components.http.ban import KEY_BAN_MANAGER
from homeassistant.config_entries import SOURCE_USER, ConfigEntryState
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import device_registry as dr, entity_registry as er, issue_registry as ir
from homeassistant.setup import async_setup_component
from homeassistant.util import dt as dt_util

from .conftest import THRESHOLD

ME = "127.0.0.1"
SENSOR = "sensor.ban_allowlist_banned_ips"


async def add(hass, allowed):
    entry = MockConfigEntry(
        domain=DOMAIN, minor_version=2, subentries_data=[subentry(a, n).as_dict() for a, n in allowed.items()]
    )
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    return entry


async def change(hass, entry, allowed):
    """Make the list exactly this, the way the screens do."""
    for sub in list(entry.subentries.values()):
        hass.config_entries.async_remove_subentry(entry, sub.subentry_id)
    for address, name in allowed.items():
        hass.config_entries.async_add_subentry(entry, subentry(address, name))
    await hass.async_block_till_done()


async def yes(manager, r):
    """The addresses in these tests aren't home addresses: answer the extra question."""
    assert r["step_id"] == "outside"
    return await manager.async_configure(r["flow_id"], {"mine": True})


def ban_file(hass) -> str:
    path = Path(hass.config.path("ip_bans.yaml"))
    return path.read_text() if path.exists() else ""


async def fail_logins(http, times=THRESHOLD):
    for _ in range(times):
        await http()


async def test_unlisted_is_still_banned(hass, http):
    await add(hass, {"192.0.2.7": "someone else"})
    await fail_logins(http)
    assert await http() == 403
    assert ME in ban_file(hass)
    assert hass.states.get(SENSOR).state == "1"


@pytest.mark.parametrize("listed", [ME, "127.0.0.0/24"])
async def test_listed_is_never_banned(hass, http, listed):
    events = async_capture_events(hass, "ban_allowlist_prevented")
    await add(hass, {listed: "me"})
    await fail_logins(http, THRESHOLD * 2 + 1)
    assert await http() == 401
    assert ban_file(hass) == ""
    assert hass.states.get(SENSOR).state == "0"
    assert [e.data for e in events] == [{"ip": ME, "attempts": THRESHOLD}] * 2
    notes = hass.data["persistent_notification"]
    assert f"{DOMAIN}_{ME}" in notes and "ip-ban" not in notes


async def test_no_false_notice_even_when_dns_is_slow(hass, http):
    """Since 2026.12 the "Banning" notice comes after a reverse DNS lookup, not right after the ban."""
    shown = []
    pn.async_register_callback(hass, lambda change, notes: shown.append(change) if "ip-ban" in notes else None)
    await add(hass, {ME: ""})
    with patch("homeassistant.components.http.ban.gethostbyaddr", side_effect=lambda ip: time.sleep(0.2) or ("me.test", [], [ip])):
        await fail_logins(http)
    assert "ip-ban" not in hass.data["persistent_notification"]
    assert shown  # it was posted, and taken away


async def test_false_notice_replacing_an_older_one(hass, http):
    await add(hass, {ME: ""})
    pn.async_create(hass, "Too many login attempts from 192.0.2.3", "Banning IP address", "ip-ban")
    await asyncio.gather(*(http() for _ in range(THRESHOLD * 3)))
    await hass.async_block_till_done()
    assert "ip-ban" not in hass.data["persistent_notification"]
    pn.async_create(hass, "", "odd", "ip-ban")  # must not raise


async def test_notice_is_kept_once_it_is_true(hass, http):
    entry = await add(hass, {ME: ""})
    await fail_logins(http)
    await change(hass, entry, {})
    await fail_logins(http)
    assert await http() == 403 and "ip-ban" in hass.data["persistent_notification"]


async def test_real_ban_notice_stays(hass, http):
    await add(hass, {"192.0.2.7": ""})
    await fail_logins(http)
    assert "ip-ban" in hass.data["persistent_notification"]


async def test_ban_and_unban_at_the_same_time(hass, http):
    """A ban written while the file is being rewritten must survive."""
    entry = await add(hass, {})
    manager = hass.http.app[KEY_BAN_MANAGER]
    await fail_logins(http)
    slow = bans._rewrite
    with patch.object(bans, "_rewrite", side_effect=lambda path, nets: (slow(path, nets), time.sleep(0.2))[0]):
        hass.config_entries.async_add_subentry(entry, subentry(ME, ""))
        await asyncio.gather(*(manager.async_add_ban(ip_address(f"192.0.2.{i}")) for i in range(1, 9)))
        await hass.async_block_till_done()
    assert ME not in ban_file(hass) and all(f"192.0.2.{i}:" in ban_file(hass) for i in range(1, 9))


async def test_broken_or_readonly_file_does_not_stop_us(hass, http):
    Path(hass.config.path("ip_bans.yaml")).write_text("a: [unclosed")
    entry = await add(hass, {ME: ""})
    assert entry.state is ConfigEntryState.LOADED
    await hass.http.app[KEY_BAN_MANAGER].async_add_ban(ip_address("192.0.2.1"))
    with patch.object(bans, "write_utf8_file_atomic", side_effect=OSError("read-only")):
        await change(hass, entry, {"192.0.2.1": ""})
    assert bans.current_bans(hass) == []


async def test_link_local_ban_is_shown_and_lifted(hass, http):
    entry = await add(hass, {})
    await hass.http.app[KEY_BAN_MANAGER].async_add_ban(ip_address("fe80::1%eth0"))
    await hass.async_block_till_done()
    assert hass.states.get(SENSOR).attributes["banned"] == ["fe80::1%eth0"]
    r = await configure(hass, entry)
    await hass.config_entries.options.async_configure(r["flow_id"], {"blocked": ["fe80::1%eth0"]})
    await hass.async_block_till_done()
    assert bans.current_bans(hass) == []


async def test_adding_an_address_unbans_it(hass, http):
    entry = await add(hass, {})
    await fail_logins(http)
    assert await http() == 403
    await change(hass, entry, {ME: ""})
    assert await http() == 401
    assert ME not in ban_file(hass)


async def test_removing_an_address_ends_the_protection(hass, http):
    entry = await add(hass, {ME: ""})
    await fail_logins(http)
    await change(hass, entry, {})
    await fail_logins(http)
    assert await http() == 403


async def test_ban_from_before_is_lifted_at_startup(hass, http):
    await hass.http.app[KEY_BAN_MANAGER].async_add_ban(ip_address(ME))
    await hass.http.app[KEY_BAN_MANAGER].async_add_ban(ip_address("192.0.2.9"))
    assert await http() == 403
    await add(hass, {ME: ""})
    assert await http() == 401
    assert ME not in ban_file(hass) and "192.0.2.9" in ban_file(hass)


async def test_unload_and_reload(hass, http):
    entry = await add(hass, {ME: ""})
    assert await hass.config_entries.async_unload(entry.entry_id)
    await fail_logins(http)
    assert await http() == 403
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert await http() == 401


async def test_unload_with_another_wrapper_on_top(hass, http):
    entry = await add(hass, {ME: ""})
    manager = hass.http.app[KEY_BAN_MANAGER]
    ours = manager.async_add_ban
    manager.async_add_ban = other = lambda ip: ours(ip)
    assert await hass.config_entries.async_unload(entry.entry_id)
    assert manager.async_add_ban is other
    # loaded again, our new guard now sits on top of our old one: no deadlock, and it works
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    async with asyncio.timeout(5):
        await manager.async_add_ban(ip_address("192.0.2.3"))
        await fail_logins(http)
        assert await http() == 401
        assert await hass.config_entries.async_unload(entry.entry_id)
        await fail_logins(http)
        assert await http() == 403


async def test_setup_screen(hass, http):
    r = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    assert r["type"] is FlowResultType.FORM and not r["errors"]
    r = await hass.config_entries.flow.async_configure(r["flow_id"], {})
    assert r["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done()
    assert bans.allowed(r["result"]) == {}


async def configure(hass, entry, choose="blocked"):
    """Open Configure and pick from its menu."""
    r = await hass.config_entries.options.async_init(entry.entry_id)
    assert r["type"] is FlowResultType.MENU and r["menu_options"] == ["blocked", "recent"]
    return await hass.config_entries.options.async_configure(r["flow_id"], {"next_step_id": choose})


async def start(hass, entry):
    """Open Add protected device."""
    return await hass.config_entries.subentries.async_init((entry.entry_id, "device"), context={"source": SOURCE_USER})


def offered(r):
    return {o["value"]: o["label"] for o in r["data_schema"].schema["pick"].config["options"]}


async def test_pick_a_known_device(hass, http):
    hass.states.async_set("device_tracker.tablet", "home", {"ip": "192.168.1.21", "friendly_name": "Kitchen tablet"})
    hass.states.async_set("device_tracker.old", "home", {"ip": "192.168.1.30", "friendly_name": "Already there"})
    hass.states.async_set("device_tracker.vpn", "home", {"ip": "8.8.8.8", "friendly_name": "Not at home"})
    hass.states.async_set("device_tracker.odd", "home", {"ip": "unknown", "friendly_name": "No address"})
    entry = await add(hass, {"192.168.1.30": "Already there"})
    with patch("custom_components.ban_allowlist.known.home_network", return_value="192.168.1.0/24"):
        r = await start(hass, entry)
        assert offered(r) == {
            "192.168.1.21": "Kitchen tablet (192.168.1.21)",
            "manual": "Type an address myself",
            "network": "Everything on my home network (192.168.1.0/24)",
        }
        r = await hass.config_entries.subentries.async_configure(r["flow_id"], {"pick": "192.168.1.21"})
    assert r["step_id"] == "details"
    shown = {str(k): k.description["suggested_value"] for k in r["data_schema"].schema}
    assert shown == {"name": "Kitchen tablet", "address": "192.168.1.21"}
    r = await hass.config_entries.subentries.async_configure(r["flow_id"], shown)
    assert r["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done()
    assert bans.allowed(entry) == {"192.168.1.30": "Already there", "192.168.1.21": "Kitchen tablet"}


async def test_the_device_i_am_using(hass, http):
    entry = await add(hass, {})
    hass.states.async_set("device_tracker.p", "home", {"ip": "192.168.1.20", "friendly_name": "My phone"})
    for remote, wanted in (("192.168.1.20", "The device I'm using now (My phone, 192.168.1.20)"), ("192.168.1.99", "The device I'm using now (192.168.1.99)"), ("8.8.8.8", None), ("127.0.0.1", None), (None, None)):
        token = known.current_request.set(SimpleNamespace(remote=remote, headers={}))
        try:
            r = await start(hass, entry)
        finally:
            known.current_request.reset(token)
        assert offered(r).get(f"this:{remote}") == wanted, remote
        if remote == "192.168.1.20":
            assert "192.168.1.20" not in offered(r)  # not twice
            r = await hass.config_entries.subentries.async_configure(r["flow_id"], {"pick": "this:192.168.1.20"})
            assert {str(k): k.description["suggested_value"] for k in r["data_schema"].schema} == {"name": "My phone", "address": "192.168.1.20"}


async def test_never_offers_a_proxy(hass, http):
    entry = await add(hass, {})
    for headers in ({"X-Forwarded-For": "8.8.8.8"}, {"Via": "1.1 proxy"}):
        token = known.current_request.set(SimpleNamespace(remote="192.168.1.99", headers=headers))
        try:
            assert not any(k.startswith("this:") for k in offered(await start(hass, entry)))
        finally:
            known.current_request.reset(token)
    assert known._private("0.0.0.0") is None and known._private("::") is None and known._private("224.0.0.1") is None


async def test_unknown_current_device_must_be_compared(hass, http):
    entry = await add(hass, {})
    token = known.current_request.set(SimpleNamespace(remote="192.168.1.99", headers={}))
    try:
        r = await start(hass, entry)
    finally:
        known.current_request.reset(token)
    r = await hass.config_entries.subentries.async_configure(r["flow_id"], {"pick": "this:192.168.1.99"})
    assert r["step_id"] == "details_this"
    r = await hass.config_entries.subentries.async_configure(r["flow_id"], {"name": "Me", "address": "192.168.1.99"})
    assert r["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done()


async def test_typed_network_always_shows_the_warning(hass, http):
    entry = await add(hass, {"192.0.2.5": "Phone"})
    net = {"name": "Lab", "address": "192.0.2.0/24"}
    r = await start(hass, entry)
    r = await hass.config_entries.subentries.async_configure(r["flow_id"], {"pick": "manual"})
    r = await hass.config_entries.subentries.async_configure(r["flow_id"], net)
    assert r["type"] is FlowResultType.FORM and r["step_id"] == "details_network" and not r["errors"]
    r = await yes(hass.config_entries.subentries, await hass.config_entries.subentries.async_configure(r["flow_id"], net))
    assert r["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done()
    sid = next(i for i, sub in entry.subentries.items() if sub.title == "Phone")
    r = await hass.config_entries.subentries.async_init((entry.entry_id, "device"), context={"source": "reconfigure", "subentry_id": sid})
    net = {"name": "Phones", "address": "198.51.100.0/24"}
    r = await hass.config_entries.subentries.async_configure(r["flow_id"], net)
    assert r["step_id"] == "details_network"
    r = await yes(hass.config_entries.subentries, await hass.config_entries.subentries.async_configure(r["flow_id"], net))
    assert r["reason"] == "reconfigure_successful"
    await hass.async_block_till_done()
    assert bans.allowed(entry) == {"192.0.2.0/24": "Lab", "198.51.100.0/24": "Phones"}


async def test_protected_while_its_ban_was_waiting(hass, http):
    entry = await add(hass, {})
    manager = hass.http.app[KEY_BAN_MANAGER]
    async with bans.file_lock(hass):
        ban = hass.async_create_task(manager.async_add_ban(ip_address(ME)))
        await asyncio.sleep(0)
        hass.config_entries.async_add_subentry(entry, subentry(ME, "me"))
        await asyncio.sleep(0.05)
    await ban
    await hass.async_block_till_done()
    assert bans.current_bans(hass) == [] and ME not in ban_file(hass)


async def test_unblocked_elsewhere_still_gets_protected(hass, http):
    entry = await add(hass, {})
    await fail_logins(http)
    r = await configure(hass, entry)
    await bans.async_lift(hass, bans.networks([ME]))
    await yes(hass.config_entries.options, await hass.config_entries.options.async_configure(r["flow_id"], {"blocked": [ME], "protect": True}))
    await hass.async_block_till_done()
    assert bans.allowed(entry) == {ME: ME}


async def test_whole_network(hass, http):
    entry = await add(hass, {})
    with patch("custom_components.ban_allowlist.known.home_network", return_value="127.0.0.0/24"):
        r = await start(hass, entry)
        r = await hass.config_entries.subentries.async_configure(r["flow_id"], {"pick": "network"})
    assert r["step_id"] == "details_network"
    r = await hass.config_entries.subentries.async_configure(r["flow_id"], {"name": "Home network", "address": "127.0.0.0/24"})
    r = await yes(hass.config_entries.subentries, r)
    assert r["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done()
    await fail_logins(http, THRESHOLD + 1)
    assert await http() == 401


async def test_type_an_address(hass, http):
    entry = await add(hass, {"192.0.2.5": "Phone"})
    r = await start(hass, entry)
    r = await hass.config_entries.subentries.async_configure(r["flow_id"], {"pick": "manual"})
    for text, error in (("my phone", "bad_address"), ("0.0.0.0/0", "too_wide"), ("10.0.0.0/8", "too_wide"), ("::/0", "too_wide"), ("192.0.2.77/24", "host_bits"),
                        ("::ffff:192.0.2.20/120", "host_bits"), ("fe80::1%eth0", "bad_address"), ("192.0.2.5", "duplicate"), ("192.0.2.5/32", "duplicate")):
        r = await hass.config_entries.subentries.async_configure(r["flow_id"], {"name": "Tablet", "address": text})
        assert r["errors"] == {"address": error}, text
        kept = {str(k): k.description["suggested_value"] for k in r["data_schema"].schema}
        assert kept == {"name": "Tablet", "address": text}
    r = await hass.config_entries.subentries.async_configure(r["flow_id"], {"address": " 192.0.2.6 "})
    r = await yes(hass.config_entries.subentries, r)
    assert r["type"] is FlowResultType.CREATE_ENTRY and r["title"] == "192.0.2.6"
    await hass.async_block_till_done()


async def test_edit_and_delete(hass, http):
    entry = await add(hass, {"192.0.2.5": "Phone", "192.0.2.6": "Tablet"})
    sid = next(i for i, sub in entry.subentries.items() if sub.title == "Phone")
    r = await hass.config_entries.subentries.async_init((entry.entry_id, "device"), context={"source": "reconfigure", "subentry_id": sid})
    assert {str(k): k.description["suggested_value"] for k in r["data_schema"].schema} == {"name": "Phone", "address": "192.0.2.5"}
    r = await hass.config_entries.subentries.async_configure(r["flow_id"], {"name": "Phone", "address": "192.0.2.6"})
    assert r["errors"] == {"address": "duplicate"}
    r = await hass.config_entries.subentries.async_configure(r["flow_id"], {"name": "My phone", "address": ME})
    r = await yes(hass.config_entries.subentries, r)
    assert r["reason"] == "reconfigure_successful"
    await hass.async_block_till_done()
    assert bans.allowed(entry) == {ME: "My phone", "192.0.2.6": "Tablet"}
    await fail_logins(http, THRESHOLD + 1)
    assert await http() == 401
    hass.config_entries.async_remove_subentry(entry, sid)
    await hass.async_block_till_done()
    await fail_logins(http)
    assert await http() == 403


async def test_unblock_screen(hass, http):
    entry = await add(hass, {"192.0.2.5": "Phone"})
    r = await configure(hass, entry)
    assert r["step_id"] == "none"
    assert (await hass.config_entries.options.async_configure(r["flow_id"], {}))["type"] is FlowResultType.CREATE_ENTRY
    await fail_logins(http)
    hass.states.async_set("device_tracker.t", "home", {"ip": "192.168.1.21", "friendly_name": "Tablet"})
    await hass.http.app[KEY_BAN_MANAGER].async_add_ban(ip_address("192.168.1.21"))
    assert await http() == 403
    r = await configure(hass, entry)
    labels = [o["label"] for o in r["data_schema"].schema["blocked"].config["options"]]
    assert labels == [f"NOT on your home network ({ME})", "Tablet (192.168.1.21)"]
    r = await hass.config_entries.options.async_configure(r["flow_id"], {"protect": True})
    assert r["errors"] == {"blocked": "none_selected"} and bans.allowed(entry) == {"192.0.2.5": "Phone"}
    r = await hass.config_entries.options.async_configure(r["flow_id"], {"blocked": [ME, "192.168.1.21"], "protect": True})
    r = await yes(hass.config_entries.options, r)
    await hass.async_block_till_done()
    assert bans.allowed(entry) == {"192.0.2.5": "Phone", ME: ME, "192.168.1.21": "Tablet"}
    assert await http() == 401 and "ip-ban" not in hass.data["persistent_notification"]


async def test_unblock_without_protecting(hass, http):
    entry = await add(hass, {})
    await fail_logins(http)
    r = await configure(hass, entry)
    await hass.config_entries.options.async_configure(r["flow_id"], {"blocked": [ME]})
    await hass.async_block_till_done()
    assert await http() == 401 and bans.allowed(entry) == {}


async def ban(hass, *addresses):
    for address in addresses:
        await hass.http.app[KEY_BAN_MANAGER].async_add_ban(ip_address(address))
    await hass.async_block_till_done()


def labels(r):
    field = r["data_schema"].schema.get("blocked")
    return [o["label"] for o in field.config["options"]] if field else None


async def test_recently_blocked(hass, http, freezer):
    await hass.config.async_set_time_zone("America/New_York")
    freezer.move_to("2026-12-20 18:00:00+00:00")
    hass.states.async_set("device_tracker.t", "home", {"ip": "192.168.1.21", "friendly_name": "Tablet"})
    entry = await add(hass, {"192.168.1.30": "Mine"})
    assert (await configure(hass, entry, "recent"))["step_id"] == "recent_none"
    await ban(hass, "192.168.1.9", "192.168.1.21")
    await bans.async_lift(hass, bans.networks(["192.168.1.21"]))
    freezer.move_to("2026-12-25 01:14:00+00:00")
    await ban(hass, "192.168.1.21", "8.8.8.8")
    await bans.async_lift(hass, bans.networks(["192.168.1.21"]))
    freezer.move_to("2026-12-25 18:00:00+00:00")
    r = await configure(hass, entry, "recent")
    assert labels(r) == ["Tablet (192.168.1.21) - yesterday 8:14 PM, 2 times in 30 days", "NOT on your home network (8.8.8.8) - yesterday 8:14 PM, still blocked"]
    go = lambda d: hass.config_entries.options.async_configure(r["flow_id"], d)  # noqa: E731
    assert (await go({}))["errors"] == {"base": "none_selected"}
    r = await go({"older": True})
    assert not r["errors"] and labels(r)[2] == "Unknown device (192.168.1.9) - Dec 20 1:00 PM, still blocked"
    r = await go({"older": True, "blocked": ["192.168.1.21", "192.168.1.9"]})
    assert r["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done()
    assert bans.allowed(entry) == {"192.168.1.30": "Mine", "192.168.1.21": "Tablet", "192.168.1.9": "192.168.1.9"}
    assert bans.current_bans(hass) == ["8.8.8.8"]
    assert labels(await configure(hass, entry, "recent")) == ["NOT on your home network (8.8.8.8) - yesterday 8:14 PM, still blocked"]
    freezer.move_to("2026-12-28 18:00:00+00:00")
    r = await configure(hass, entry, "recent")
    assert r["step_id"] == "recent_quiet" and labels(r) is None  # only older ones
    r = await hass.config_entries.options.async_configure(r["flow_id"], {"older": False})
    assert r["step_id"] == "recent_quiet" and not r["errors"]
    r = await hass.config_entries.options.async_configure(r["flow_id"], {"older": True})
    assert r["step_id"] == "recent_older" and len(labels(r)) == 1
    r = await hass.config_entries.options.async_configure(r["flow_id"], {"older": True})
    assert r["errors"] == {"base": "none_selected"}
    freezer.move_to("2027-01-30 18:00:00+00:00")
    assert (await configure(hass, entry, "recent"))["step_id"] == "recent_none"


@pytest.mark.parametrize("screen", ["recent", "blocked"])
async def test_outside_address_needs_a_second_yes(hass, http, screen):
    entry = await add(hass, {})
    await ban(hass, "8.8.8.8", "100.100.1.1", "192.168.1.9")
    r = await configure(hass, entry, screen)
    go = lambda d: hass.config_entries.options.async_configure(r["flow_id"], d)  # noqa: E731
    r = await go({"blocked": ["8.8.8.8", "100.100.1.1", "192.168.1.9"], **({"protect": True} if screen == "blocked" else {})})
    assert r["step_id"] == "outside" and r["description_placeholders"]["items"] == "- 8.8.8.8\n- 100.100.1.1"
    r = await go({"mine": False})
    assert r["errors"] == {"mine": "not_confirmed"} and bans.allowed(entry) == {} and len(bans.current_bans(hass)) == 3
    r = await go({"mine": True})
    assert r["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done()
    assert set(bans.allowed(entry)) == {"8.8.8.8", "100.100.1.1", "192.168.1.9"} and bans.current_bans(hass) == []


async def test_names_carry_over_and_outside_is_always_marked(hass, http):
    entry = await add(hass, {})
    entry.runtime_data.add("192.168.1.8", "Old laptop")  # known when it was blocked, not any more
    entry.runtime_data.add("8.8.8.8", "Friendly name")
    r = await configure(hass, entry, "recent")
    assert {x.split(" - ")[0] for x in labels(r)} == {"Old laptop (192.168.1.8)", "NOT on your home network, Friendly name (8.8.8.8)"}
    await hass.config_entries.options.async_configure(r["flow_id"], {"blocked": ["192.168.1.8"]})
    await hass.async_block_till_done()
    assert bans.allowed(entry) == {"192.168.1.8": "Old laptop"}


async def test_outside_address_can_be_unblocked_only(hass, http):
    entry = await add(hass, {})
    await ban(hass, "8.8.8.8")
    r = await configure(hass, entry)
    r = await hass.config_entries.options.async_configure(r["flow_id"], {"blocked": ["8.8.8.8"]})
    assert r["type"] is FlowResultType.CREATE_ENTRY and bans.allowed(entry) == {} and bans.current_bans(hass) == []


@pytest.mark.parametrize("address", ["8.8.8.8", "8.8.8.8/32", "::ffff:8.8.8.8", "2001:4860::1", "100.100.1.1", "127.0.0.1", "172.17.0.2", "172.30.33.4", "169.254.1.1", "8.8.8.0/24", "2001:db8::/48", "172.17.0.0/16"])
async def test_typed_outside_address_needs_a_yes_too(hass, http, address):
    entry = await add(hass, {"192.168.1.5": "Phone"})
    norm = bans.normalize(address)
    sid = next(iter(entry.subentries))
    for ctx in ({"source": SOURCE_USER}, {"source": "reconfigure", "subentry_id": sid}):
        r = await hass.config_entries.subentries.async_init((entry.entry_id, "device"), context=ctx)
        go = lambda d: hass.config_entries.subentries.async_configure(r["flow_id"], d)  # noqa: B023, E731
        if ctx["source"] == SOURCE_USER:
            await go({"pick": "manual"})
        n = await go({"name": "X", "address": address})
        if "/" in norm:
            assert n["step_id"] == "details_network"
            n = await go({"name": "X", "address": address})
        assert n["step_id"] == "outside" and norm in n["description_placeholders"]["items"]
        assert (await go({"mine": False}))["errors"] == {"mine": "not_confirmed"}
        assert bans.allowed(entry) == {"192.168.1.5": "Phone"}
        if ctx["source"] != SOURCE_USER:
            assert (await go({"mine": True}))["reason"] == "reconfigure_successful"
            await hass.async_block_till_done()
            assert bans.allowed(entry) == {norm: "X"}
            r = await hass.config_entries.subentries.async_init((entry.entry_id, "device"), context=ctx)
            assert (await go({"name": "New name", "address": address}))["reason"] == "reconfigure_successful"  # only the name
        await hass.async_block_till_done()


async def test_another_network_shows_its_own_warning(hass, http):
    entry = await add(hass, {})
    with patch("custom_components.ban_allowlist.known.home_network", return_value="192.168.1.0/24"):
        r = await start(hass, entry)
        r = await hass.config_entries.subentries.async_configure(r["flow_id"], {"pick": "network"})
    assert r["step_id"] == "details_network"
    r = await hass.config_entries.subentries.async_configure(r["flow_id"], {"address": "192.168.0.0/16"})
    assert r["type"] is FlowResultType.FORM and r["step_id"] == "details_network"
    r = await hass.config_entries.subentries.async_configure(r["flow_id"], {"address": "192.168.0.0/16"})
    assert r["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done()


async def test_unload_while_a_ban_waits(hass, http):
    entry = await add(hass, {})
    past = entry.runtime_data
    async with bans.file_lock(hass):
        task = hass.async_create_task(hass.http.app[KEY_BAN_MANAGER].async_add_ban(ip_address("192.168.1.9")))
        await asyncio.sleep(0)
        assert await hass.config_entries.async_unload(entry.entry_id)
    await task
    assert past.recent() == [] and bans.current_bans(hass) == ["192.168.1.9"]


async def test_history_is_kept_and_bounded(hass, http, freezer):
    entry = await add(hass, {ME: ""})
    await fail_logins(http)
    assert entry.runtime_data.recent() == []  # not blocked, so not in the list
    await ban(hass, "192.168.1.9", "fe80::1%eth0")
    freezer.tick(60)
    for i in range(80):
        entry.runtime_data.add(f"8.8.{i}.8", None)
    entry.runtime_data.add("::ffff:192.168.1.9", None)
    now = [b.address for b in entry.runtime_data.recent()]
    assert len(now) == 50 and "::ffff:192.168.1.9" not in now and {"192.168.1.9", "fe80::1"} <= set(now)
    assert await hass.config_entries.async_reload(entry.entry_id)
    assert [b.address for b in entry.runtime_data.recent()] == now
    for _ in range(300):
        entry.runtime_data.add("192.168.1.9", "TV")
    assert entry.runtime_data.recent()[0].count == 100
    await history.store(hass).async_save({"junk": {}, "192.0.2.1": {"times": ["x", None]}, "192.0.2.2": 5, "192.168.1.7": {"times": [dt_util.utcnow().isoformat()]}})
    past = history.History(hass)
    await past.async_load()
    assert [b.address for b in past.recent()] == ["192.168.1.7"]
    assert await hass.config_entries.async_remove(entry.entry_id)
    assert await history.store(hass).async_load() is None


async def test_blocked_notice_says_who_and_how(hass, http):
    hass.states.async_set("device_tracker.t", "home", {"ip": "192.168.1.21", "friendly_name": "Tablet"})
    await add(hass, {})
    await hass.http.app[KEY_BAN_MANAGER].async_add_ban(ip_address("192.168.1.21"))
    pn.async_create(hass, "Too many login attempts from 192.168.1.21", "Banning IP address", "ip-ban")
    await hass.async_block_till_done()
    note = hass.data["persistent_notification"]["ip-ban"]
    assert note["title"] == "Tablet was blocked" and "Configure" in note["message"]


async def test_old_list_moves_over(hass, http):
    entry = MockConfigEntry(domain=DOMAIN, options={"phones": {ME: "My phone", "192.0.2.0/24": "", "junk": "x"}})
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.LOADED and (entry.version, entry.minor_version) == (1, 2)
    assert bans.allowed(entry) == {ME: "My phone", "192.0.2.0/24": "192.0.2.0/24"}
    assert "junk x" in ir.async_get(hass).async_get_issue(DOMAIN, "left_out").translation_placeholders["items"]
    assert entry.options["phones"][ME] == "My phone"  # still there for going back to 3.x
    await fail_logins(http, THRESHOLD + 1)
    assert await http() == 401
    assert await hass.config_entries.async_reload(entry.entry_id)
    assert len(entry.subentries) == 2
    assert hass.states.get(SENSOR).attributes["never_banned"][ME] == "My phone"


async def test_device_from_3_0_is_cleaned_up(hass, http):
    entry = MockConfigEntry(domain=DOMAIN, minor_version=2)
    entry.add_to_hass(hass)
    device = dr.async_get(hass).async_get_or_create(config_entry_id=entry.entry_id, identifiers={(DOMAIN, entry.entry_id)})
    er.async_get(hass).async_get_or_create("sensor", DOMAIN, f"{entry.entry_id}_banned", config_entry=entry, device_id=device.id, suggested_object_id="my_own_name")
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert dr.async_get(hass).async_get(device.id) is None
    assert hass.states.get("sensor.my_own_name").state == "0"  # same sensor, same id


async def test_home_network(hass):
    a = {"name": "eth0", "index": 1, "auto": True, "ipv6": []}
    nets = [{**a, "enabled": True, "default": False, "ipv4": [{"address": "10.9.0.2", "network_prefix": 24}]},
            {**a, "enabled": True, "default": True, "ipv4": [{"address": "192.168.1.5", "network_prefix": 24}]}]
    with patch("homeassistant.components.network.async_get_adapters", return_value=nets):
        assert await known.home_network(hass) == "192.168.1.0/24"
    nets[1]["ipv4"] = [{"address": "10.0.0.5", "network_prefix": 8}, {"address": "8.8.8.8", "network_prefix": 24}]
    with patch("homeassistant.components.network.async_get_adapters", return_value=nets):
        assert await known.home_network(hass) is None


@pytest.mark.parametrize("conf", [{"ip_ban_enabled": False}, {"ip_ban_enabled": True}, {"ip_ban_enabled": True, "login_attempts_threshold": -1}])
async def test_says_so_when_bans_are_off(hass, tmp_path, hass_client_no_auth, conf):
    """Off, or on without a limit, which also means nobody is ever banned."""
    hass.config.config_dir = str(tmp_path)
    assert await async_setup_component(hass, "http", {"http": conf})
    r = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    assert r["step_id"] == "user_off"
    r = await hass.config_entries.flow.async_configure(r["flow_id"], {})
    assert r["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done()
    entry = r["result"]
    assert entry.state is ConfigEntryState.LOADED
    assert ir.async_get(hass).async_get_issue(DOMAIN, "bans_off")
    assert hass.states.get(SENSOR).state == "unknown" and hass.states.get(SENSOR).attributes["banning_enabled"] is False
    assert hass.states.get("binary_sensor.ban_allowlist_ip_banning").state == "off"
    r = await hass.config_entries.options.async_init(entry.entry_id)
    assert r["step_id"] == "off"
    r = await hass.config_entries.options.async_configure(r["flow_id"], {"next_step_id": "recent"})
    assert r["step_id"] == "recent_none"
    assert await hass.config_entries.async_remove(entry.entry_id)
    assert not ir.async_get(hass).async_get_issue(DOMAIN, "bans_off")


async def test_says_so_when_home_assistant_changed(hass, http):
    with patch.object(hass.http.app[KEY_BAN_MANAGER], "ip_bans_lookup", ["not", "a", "dict"]):
        entry = await add(hass, {ME: ""})
    assert entry.state is ConfigEntryState.SETUP_ERROR
    assert ir.async_get(hass).async_get_issue(DOMAIN, "unsupported_core")
    with patch.object(bans, "KEY_BAN_MANAGER", None):
        assert not bans.supported(hass) and not bans.bans_enabled(hass) and bans.current_bans(hass) == []


async def test_odd_ban_file_is_left_alone(hass, http):
    Path(hass.config.path("ip_bans.yaml")).write_text("nonsense: {}\n127.0.0.1:\n  banned_at: '2026-01-01T00:00:00+00:00'\n")
    await add(hass, {ME: ""})
    assert "nonsense" in ban_file(hass) and ME not in ban_file(hass)


def test_matching():
    nets = bans.networks({"192.0.2.0/24": "", "fd00::1": ""})
    assert bans.matches(ip_address("192.0.2.200"), nets) and bans.matches(ip_address("::ffff:192.0.2.1"), nets)
    assert not bans.matches(ip_address("192.0.3.1"), nets) and not bans.matches(ip_address("fd00::2"), nets)
    assert bans.normalize("192.0.2.9/32") == "192.0.2.9" and bans.normalize("::ffff:192.0.2.9") == "192.0.2.9"
    assert bans.normalize("::ffff:192.0.2.0/120") == "192.0.2.0/24"

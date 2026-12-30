"""Fixtures: a Home Assistant with its web server and IP bans on."""

import pytest
from pytest_homeassistant_custom_component.common import async_mock_service

from homeassistant.setup import async_setup_component

THRESHOLD = 3


@pytest.fixture(autouse=True)
def _custom(enable_custom_integrations, socket_enabled):
    """Load integrations from custom_components, and allow the local test server."""


@pytest.fixture
async def http(hass, tmp_path, hass_client_no_auth):
    """Return a function that makes one web request; the ban file is a temporary one."""
    hass.config.config_dir = str(tmp_path)
    assert await async_setup_component(hass, "http", {"http": {"ip_ban_enabled": True, "login_attempts_threshold": THRESHOLD}})
    assert await async_setup_component(hass, "api", {})
    async_mock_service(hass, "homeassistant", "restart")  # called when new web settings are not confirmed in 5 minutes
    client = await hass_client_no_auth()

    async def status() -> int:
        """401 = asked to log in, 403 = banned."""
        resp = await client.get("/api/", headers={"Authorization": "Bearer wrong"})
        await hass.async_block_till_done()
        return resp.status

    return status

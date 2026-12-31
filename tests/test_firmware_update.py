"""Tests for the firmware update entity."""

from datetime import timedelta
from unittest.mock import AsyncMock, patch

import pytest
from homeassistant.const import CONF_HOST, CONF_PASSWORD, CONF_USERNAME, Platform
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import MockConfigEntry, async_fire_time_changed

from custom_components.openwrt_ubus.const import CONF_ENABLE_FIRMWARE_UPDATE, CONF_ENABLE_SYSTEM_SENSORS, DOMAIN
from custom_components.openwrt_ubus.firmware_releases import VERSIONS_URL, installed_release, latest_release

VERSIONS = {
    "stable_version": "25.12.10",
    "oldstable_version": "24.10.8",
    "upcoming_version": "",
    "versions_list": ["25.12.10", "25.12.9", "25.12.0-rc5", "25.12.0", "24.10.8", "24.10.7", "23.05.6"],
}
ENTITY_ID = "update.openwrt_firmware"


def board(version="25.12.9", distribution="OpenWrt"):
    return {
        "hostname": "OpenWrt",
        "model": "GL.iNet GL-MT6000",
        "release": {"distribution": distribution, "version": version},
    }


@pytest.mark.parametrize(
    ("installed", "expected"),
    [
        ("25.12.9", "25.12.10"),
        ("25.12.10", "25.12.10"),
        ("25.12.0-rc5", "25.12.10"),
        ("24.10.7", "24.10.8"),
        ("23.05.5", "25.12.10"),
        ("26.10.0-rc1", "26.10.0-rc1"),
        ("SNAPSHOT", None),
        (None, None),
    ],
)
def test_latest_release(installed, expected):
    assert latest_release(installed, VERSIONS) == expected


def test_installed_release():
    assert installed_release(board()) == "25.12.9"
    assert installed_release(board("21.02-SNAPSHOT")) is None
    assert installed_release(board(distribution="ImmortalWrt")) is None
    assert installed_release({}) is None
    assert installed_release(None) is None


@pytest.fixture
def router():
    """Set up only the update platform, with a router answering "system board"."""
    base = "custom_components.openwrt_ubus."
    with (
        patch(base + "PLATFORMS", [Platform.UPDATE]),
        patch(base + "ExtendedUbus", return_value=AsyncMock()),
        patch(base + "shared_data_manager.ExtendedUbus", return_value=AsyncMock()) as client,
    ):
        client.return_value.system_board.return_value = board()
        yield client.return_value


async def setup(hass, host="192.168.1.1", **data):
    entry = MockConfigEntry(
        domain=DOMAIN, data={CONF_HOST: host, CONF_USERNAME: "u", CONF_PASSWORD: "p", **data}
    )
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    return entry


async def test_update_available_and_installed(hass, router, aioclient_mock):
    aioclient_mock.get(VERSIONS_URL, json=VERSIONS)
    entry = await setup(hass)
    state = hass.states.get(ENTITY_ID)
    assert state.state == "on"
    assert state.attributes["installed_version"] == "25.12.9"
    assert state.attributes["latest_version"] == "25.12.10"
    assert state.attributes["release_url"] == "https://openwrt.org/releases/25.12/notes-25.12.10"
    assert state.attributes["supported_features"] == 0

    router.system_board.return_value = board("25.12.10")
    hass.data[DOMAIN][f"data_manager_{entry.entry_id}"].invalidate_cache()
    async_fire_time_changed(hass, dt_util.utcnow() + timedelta(minutes=2))
    await hass.async_block_till_done(wait_background_tasks=True)
    assert hass.states.get(ENTITY_ID).state == "off"

    assert await hass.config_entries.async_unload(entry.entry_id)


async def test_server_unreachable_then_back(hass, router, aioclient_mock):
    aioclient_mock.get(VERSIONS_URL, status=503)
    await setup(hass)
    assert hass.states.get(ENTITY_ID).state == "unavailable"

    aioclient_mock.clear_requests()
    aioclient_mock.get(VERSIONS_URL, json=VERSIONS)
    async_fire_time_changed(hass, dt_util.utcnow() + timedelta(minutes=31))
    await hass.async_block_till_done(wait_background_tasks=True)
    assert hass.states.get(ENTITY_ID).state == "on"


async def test_two_routers_share_one_request(hass, router, aioclient_mock):
    aioclient_mock.get(VERSIONS_URL, json=VERSIONS)
    await setup(hass)
    await setup(hass, "192.168.1.2")
    assert len(hass.states.async_all("update")) == 2
    assert aioclient_mock.call_count == 1


@pytest.mark.parametrize("option", [CONF_ENABLE_FIRMWARE_UPDATE, CONF_ENABLE_SYSTEM_SENSORS])
async def test_disabled(hass, router, aioclient_mock, option):
    await setup(hass, **{option: False})
    assert not hass.states.async_all("update")
    assert aioclient_mock.call_count == 0


async def test_snapshot_has_no_entity(hass, router, aioclient_mock):
    router.system_board.return_value = board("SNAPSHOT")
    await setup(hass)
    assert not hass.states.async_all("update")
    assert aioclient_mock.call_count == 0

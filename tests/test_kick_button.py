"""Kick buttons follow a device that roams between routers (uniqueid tracking)."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from custom_components.openwrt_ubus.buttons.device_kick_button import DeviceKickButton
from custom_components.openwrt_ubus.const import DOMAIN

MAC = "00:11:22:33:44:55"


def _coordinator(host: str, *, connected: bool, hostapd: bool = True, ap_device: str = "phy0-ap0"):
    """A stand-in for the kick button coordinator of one router."""
    ubus = MagicMock()
    ubus.kick_device = AsyncMock()
    data_manager = SimpleNamespace(
        entry=SimpleNamespace(data={"host": host}, entry_id=f"entry_{host}"),
        get_ubus_connection_async=AsyncMock(return_value=ubus),
        invalidate_cache=MagicMock(),
    )
    stats = {}
    if connected:
        stats[MAC] = {"connected": True, "ap_device": ap_device, "ap_ssid": "Home", "hostname": "boiler"}
    coordinator = MagicMock()
    coordinator.data = {"device_statistics": stats, "hostapd_available": hostapd}
    coordinator.last_update_success = True
    coordinator.data_manager = data_manager
    coordinator.async_request_refresh = AsyncMock()
    coordinator.ubus = ubus
    return coordinator


def _button(hass, own, others=()):
    hass.data.setdefault(DOMAIN, {})["device_kick_coordinators"] = {
        c.data_manager.entry.entry_id: c for c in (own, *others)
    }
    button = DeviceKickButton(
        coordinator=own,
        device_mac=MAC,
        device_name="boiler",
        unique_id=MAC.replace(":", "_"),
        host=own.data_manager.entry.data["host"],
        tracking_method="uniqueid",
    )
    button.hass = hass
    return button


async def test_button_kicks_on_the_router_the_device_roamed_to(hass) -> None:
    """The button of router A kicks a device that is now on router B through B."""
    router_a = _coordinator("a.home", connected=False)
    router_b = _coordinator("b.home", connected=True, ap_device="phy1-ap0")
    button = _button(hass, router_a, [router_b])

    assert button.available is True
    assert button.extra_state_attributes["router"] == "b.home"
    assert button.extra_state_attributes["hostapd_interface"] == "hostapd.phy1-ap0"

    await button.async_press()

    router_b.ubus.kick_device.assert_awaited_once()
    assert router_b.ubus.kick_device.await_args.kwargs["hostapd_interface"] == "hostapd.phy1-ap0"
    router_a.ubus.kick_device.assert_not_awaited()
    router_b.async_request_refresh.assert_awaited_once()
    # The cached client list is dropped first, so the refresh sees the kick.
    invalidated = {c.args[0] for c in router_b.data_manager.invalidate_cache.call_args_list}
    assert "device_statistics" in invalidated


async def test_button_kicks_on_its_own_router(hass) -> None:
    """A device on the button's own router is kicked there."""
    router_a = _coordinator("a.home", connected=True)
    router_b = _coordinator("b.home", connected=False)
    button = _button(hass, router_a, [router_b])

    assert button.available is True
    await button.async_press()

    router_a.ubus.kick_device.assert_awaited_once()
    router_b.ubus.kick_device.assert_not_awaited()


@pytest.mark.parametrize(
    ("a_connected", "b_connected", "b_hostapd"),
    [
        (False, False, True),  # connected nowhere
        (False, True, False),  # on router B, whose hostapd is not reachable
    ],
)
async def test_button_unavailable(hass, a_connected, b_connected, b_hostapd) -> None:
    """Availability depends on the router the device is connected to."""
    router_a = _coordinator("a.home", connected=a_connected)
    router_b = _coordinator("b.home", connected=b_connected, hostapd=b_hostapd)
    button = _button(hass, router_a, [router_b])

    assert button.available is False


async def test_button_available_although_own_hostapd_is_down(hass) -> None:
    """The own router's hostapd does not matter when the device is on another one."""
    router_a = _coordinator("a.home", connected=False, hostapd=False)
    router_b = _coordinator("b.home", connected=True)
    button = _button(hass, router_a, [router_b])

    assert button.available is True


async def test_second_router_does_not_add_a_duplicate_button(hass, monkeypatch) -> None:
    """With uniqueid tracking only the first router adds a device's button."""
    from custom_components.openwrt_ubus.buttons import device_kick_button as module

    async def _no_migration(*_args):
        return None

    monkeypatch.setattr(module, "_migrate_kick_button_unique_ids", _no_migration)

    def _fake_coordinator(_hass, data_manager, _types, _name, _interval):
        coordinator = MagicMock()
        coordinator.data = {
            "device_statistics": {MAC: {"connected": True, "ap_device": "phy0-ap0", "hostname": "boiler"}},
            "hostapd_available": True,
        }
        coordinator.data_manager = data_manager
        coordinator.async_config_entry_first_refresh = AsyncMock()
        return coordinator

    monkeypatch.setattr(module, "SharedDataUpdateCoordinator", _fake_coordinator)

    added: dict[str, list] = {}
    for host in ("a.home", "b.home"):
        entry = SimpleNamespace(entry_id=f"entry_{host}", data={"host": host, "tracking_method": "uniqueid"})
        hass.data.setdefault(DOMAIN, {})[f"data_manager_{entry.entry_id}"] = SimpleNamespace(entry=entry)
        added[host] = []
        await module.async_setup_entry(hass, entry, lambda entities, h=host: added[h].extend(entities))

    assert len(added["a.home"]) == 1
    assert added["b.home"] == []
    assert hass.data[DOMAIN]["live_kick_buttons"] == {MAC.replace(":", "_"): "entry_a.home"}


async def test_device_tracker_coordinators_are_not_used_for_the_lookup(hass) -> None:
    """The device tracker's coordinator of a router carries no hostapd_available.

    The device tracker platform registers it under the same entry in
    "tracker_coordinators"; finding the device through it made the button
    unavailable although the device was connected and hostapd was reachable.
    """
    router_a = _coordinator("a.home", connected=False)
    router_b = _coordinator("b.home", connected=True, ap_device="phy1-ap0")
    button = _button(hass, router_a, [router_b])
    tracker_b = _coordinator("b.home", connected=True, ap_device="phy1-ap0")
    del tracker_b.data["hostapd_available"]
    hass.data[DOMAIN]["tracker_coordinators"] = {"entry_b.home": tracker_b}

    assert button.available is True
    assert button.extra_state_attributes["router"] == "b.home"


async def test_device_that_comes_back_does_not_add_a_second_button(hass, monkeypatch) -> None:
    """A device that leaves a router and comes back keeps its one button.

    The button entity stays in Home Assistant while the device is away; adding
    it again made Home Assistant log a duplicate unique ID and ignore it.
    """
    from custom_components.openwrt_ubus.buttons import device_kick_button as module

    async def _no_migration(*_args):
        return None

    monkeypatch.setattr(module, "_migrate_kick_button_unique_ids", _no_migration)
    present = {MAC: {"connected": True, "ap_device": "phy0-ap0", "hostname": "boiler"}}
    coordinators = []

    def _fake_coordinator(_hass, data_manager, _types, _name, _interval):
        coordinator = MagicMock()
        coordinator.data = {"device_statistics": dict(present), "hostapd_available": True}
        coordinator.data_manager = data_manager
        coordinator.async_config_entry_first_refresh = AsyncMock()
        coordinators.append(coordinator)
        return coordinator

    monkeypatch.setattr(module, "SharedDataUpdateCoordinator", _fake_coordinator)

    for tracking_method in ("uniqueid", "combined"):
        hass.data.pop(DOMAIN, None)
        added: list = []
        entry = SimpleNamespace(entry_id="entry_a.home", data={"host": "a.home", "tracking_method": tracking_method})
        hass.data.setdefault(DOMAIN, {})[f"data_manager_{entry.entry_id}"] = SimpleNamespace(entry=entry)
        await module.async_setup_entry(hass, entry, added.extend)
        coordinator = coordinators[-1]
        listener = coordinator.async_add_listener.call_args.args[0]

        coordinator.data = {"device_statistics": {}, "hostapd_available": True}  # roamed away
        listener()
        coordinator.data = {"device_statistics": dict(present), "hostapd_available": True}  # back again
        listener()

        assert len(added) == 1, tracking_method

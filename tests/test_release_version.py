"""The OpenWrt release is a sensor and the device's software version."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

from custom_components.openwrt_ubus.sensors.system_sensor import SENSOR_DESCRIPTIONS, SystemInfoSensor

BOARD = {
    "kernel": "6.12.58",
    "hostname": "Link",
    "system": "ARMv7 Processor rev 1 (v7l)",
    "model": "Linksys WRT1900ACS",
    "release": {
        "distribution": "OpenWrt",
        "version": "25.12.6",
        "revision": "r29521-0123456789",
        "target": "mvebu/cortexa9",
        "description": "OpenWrt 25.12.6 r29521-0123456789",
    },
}


def _sensor(key: str, board: dict) -> SystemInfoSensor:
    coordinator = MagicMock()
    coordinator.data = {"system_board": board}
    coordinator.data_manager = SimpleNamespace(entry=SimpleNamespace(data={"host": "link.home"}))
    description = next(d for d in SENSOR_DESCRIPTIONS if d.key == key)
    return SystemInfoSensor(coordinator, description)


def test_release_sensor_and_attributes() -> None:
    sensor = _sensor("board_release", BOARD)
    assert sensor._get_sensor_value() == "25.12.6"
    attrs = sensor.extra_state_attributes
    assert attrs["revision"] == "r29521-0123456789"
    assert attrs["description"] == "OpenWrt 25.12.6 r29521-0123456789"
    assert attrs["target"] == "mvebu/cortexa9"


def test_device_sw_version_is_the_release() -> None:
    assert _sensor("board_kernel", BOARD).device_info["sw_version"] == "25.12.6"


def test_without_release_falls_back() -> None:
    board = {k: v for k, v in BOARD.items() if k != "release"}
    assert _sensor("board_release", board)._get_sensor_value() is None
    assert _sensor("board_kernel", board).device_info["sw_version"] == "ARMv7 Processor rev 1 (v7l)"

"""Links between devices of this integration by device id.

Passing ``via_device`` as an identifier is deprecated in Home Assistant (stops working in 2027.8):
identifiers are only unique within a config entry, so the parent device is looked up in the
config entry and linked by its id (``via_device_id``).
"""

from __future__ import annotations

from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr

from .const import DOMAIN


def via_device_id(hass: HomeAssistant | None, entry_id: str | None, identifier: str) -> str | None:
    """Return the id of the device of this config entry with the identifier, if it exists."""
    if hass is None or not entry_id:
        return None
    device = dr.async_get(hass).async_get_device_by_identifier((DOMAIN, identifier), entry_id)
    return device.id if device else None


def with_via_device(info: dict[str, Any], hass: HomeAssistant | None, entry_id: str | None, identifier: str) -> dict[str, Any]:
    """Add ``via_device_id`` for the parent device to device info keyword arguments."""
    if device_id := via_device_id(hass, entry_id, identifier):
        info["via_device_id"] = device_id
    return info

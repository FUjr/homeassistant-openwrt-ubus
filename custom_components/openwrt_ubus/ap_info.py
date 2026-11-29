"""Helpers for reading cached access point information."""

from __future__ import annotations

import re
from typing import Any

from homeassistant.helpers import device_registry as dr

_MAC_RE = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")


def get_ap_bssid(ap_info: dict[str, Any] | None, ap_device: str | None) -> str | None:
    """Return the canonical BSSID for an AP interface from cached ``ap_info``.

    ``ap_info`` is keyed by the bare iwinfo interface name (for example
    ``phy0-ap1``), while hostapd client statistics prefix that name with
    ``hostapd.``. Strip the prefix so both wireless backends resolve.

    The value is normalised with ``dr.format_mac`` so it matches the MAC
    connection registered in the device registry.
    """
    if not ap_info or not isinstance(ap_device, str) or not ap_device:
        return None

    interface = ap_device.split(".", 1)[1] if ap_device.startswith("hostapd.") else ap_device

    ap_data = ap_info.get(interface)
    if not isinstance(ap_data, dict):
        for key, value in ap_info.items():
            if isinstance(key, str) and key.lower() == interface.lower() and isinstance(value, dict):
                ap_data = value
                break
        else:
            return None

    bssid = ap_data.get("bssid")
    if not isinstance(bssid, str) or not bssid:
        return None
    try:
        formatted = dr.format_mac(bssid)
    except (ValueError, TypeError):
        return None
    return formatted if _MAC_RE.fullmatch(formatted) else None

"""Helpers for reading cached access point information."""

from __future__ import annotations

from typing import Any


def get_ap_bssid(ap_info: dict[str, Any] | None, ap_device: str | None) -> str | None:
    """Return the BSSID for an AP interface from cached ``ap_info``.

    ``ap_info`` is keyed by the physical interface name (for example
    ``phy0-ap1``). A case-insensitive lookup keeps this tolerant of minor
    differences between ubus responses.
    """
    if not ap_info or not ap_device:
        return None

    ap_data = ap_info.get(ap_device)
    if not isinstance(ap_data, dict):
        for key, value in ap_info.items():
            if isinstance(key, str) and key.lower() == ap_device.lower() and isinstance(value, dict):
                ap_data = value
                break
        else:
            return None

    bssid = ap_data.get("bssid")
    if isinstance(bssid, str) and bssid:
        return bssid
    return None

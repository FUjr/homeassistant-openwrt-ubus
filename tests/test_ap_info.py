"""Tests for cached AP info helpers."""

from custom_components.openwrt_ubus.ap_info import get_ap_bssid


def test_returns_canonical_bssid_for_known_interface():
    ap_info = {"phy0-ap1": {"bssid": "AA:BB:CC:DD:EE:01", "ssid": "guests"}}

    assert get_ap_bssid(ap_info, "phy0-ap1") == "aa:bb:cc:dd:ee:01"


def test_hostapd_prefixed_interface_resolves():
    ap_info = {"phy0-ap1": {"bssid": "AA-BB-CC-DD-EE-01"}}

    assert get_ap_bssid(ap_info, "hostapd.phy0-ap1") == "aa:bb:cc:dd:ee:01"


def test_interface_lookup_is_case_insensitive():
    ap_info = {"Phy0-Ap1": {"bssid": "aa:bb:cc:dd:ee:02"}}

    assert get_ap_bssid(ap_info, "phy0-ap1") == "aa:bb:cc:dd:ee:02"


def test_missing_interface_returns_none():
    ap_info = {"phy0-ap1": {"bssid": "AA:BB:CC:DD:EE:01"}}

    assert get_ap_bssid(ap_info, "phy1-ap1") is None


def test_missing_invalid_or_malformed_bssid_returns_none():
    assert get_ap_bssid({"phy0-ap1": {}}, "phy0-ap1") is None
    assert get_ap_bssid({"phy0-ap1": {"bssid": ""}}, "phy0-ap1") is None
    assert get_ap_bssid({"phy0-ap1": {"bssid": 12345}}, "phy0-ap1") is None
    assert get_ap_bssid({"phy0-ap1": {"bssid": "unknown"}}, "phy0-ap1") is None


def test_empty_inputs_return_none():
    assert get_ap_bssid(None, "phy0-ap1") is None
    assert get_ap_bssid({}, "phy0-ap1") is None
    assert get_ap_bssid({"phy0-ap1": {"bssid": "AA:BB:CC:DD:EE:01"}}, None) is None

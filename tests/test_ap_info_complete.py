"""AP info gaps that drivers leave are filled or marked unknown."""

from __future__ import annotations

from custom_components.openwrt_ubus.extended_ubus import _complete_ap_info


def test_noise_zero_is_unknown_and_real_noise_stays() -> None:
    data = {
        "phy0-ap0": {"phy": "phy0", "channel": 11, "noise": 0},
        "phy1-ap0": {"phy": "phy1", "channel": 140, "noise": -92},
    }
    _complete_ap_info(data, list(data.values()))
    assert data["phy0-ap0"]["noise"] is None
    assert data["phy1-ap0"]["noise"] == -92


def test_ap_without_channel_takes_it_from_the_backhaul_on_the_same_radio() -> None:
    ap = {"phy": "phy0", "ssid": "Home", "mode": "Master", "channel": 0, "htmode": "NOHT"}
    sta = {"phy": "phy0", "ssid": "Backhaul", "mode": "Client", "channel": 11,
           "frequency": 2462, "htmode": "HT20", "center_chan1": 11}
    other = {"phy": "phy1", "ssid": "Home 5G", "channel": 36, "frequency": 5180, "htmode": "VHT80"}
    data = {"phy0-ap0": ap, "phy1-ap0": other}
    _complete_ap_info(data, [ap, sta, other])
    assert (ap["channel"], ap["frequency"], ap["htmode"], ap["center_chan1"]) == (11, 2462, "HT20", 11)
    assert other["htmode"] == "VHT80"  # untouched


def test_ap_with_channel_but_no_ht_mode_takes_the_radio_ht_mode() -> None:
    ap = {"phy": "phy0", "channel": 11, "htmode": "NOHT"}
    sta = {"phy": "phy0", "channel": 11, "htmode": "HT20", "frequency": 2462}
    data = {"phy0-ap0": ap}
    _complete_ap_info(data, [ap, sta])
    assert (ap["channel"], ap["htmode"]) == (11, "HT20")


def test_legacy_radio_stays_legacy() -> None:
    """When no interface on the radio reports an HT mode, NOHT is real."""
    ap = {"phy": "phy0", "channel": 1, "htmode": "NOHT"}
    sta = {"phy": "phy0", "channel": 1, "htmode": "NOHT"}
    data = {"phy0-ap0": ap}
    _complete_ap_info(data, [ap, sta])
    assert (ap["channel"], ap["htmode"]) == (1, "NOHT")


def test_no_sibling_keeps_the_gap() -> None:
    ap = {"phy": "phy0", "channel": 0, "htmode": "NOHT"}
    data = {"phy0-ap0": ap}
    _complete_ap_info(data, [ap])
    assert (ap["channel"], ap["htmode"]) == (0, "NOHT")

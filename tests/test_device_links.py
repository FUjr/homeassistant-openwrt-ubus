"""Device links and cleanup without deprecated device registry calls (invented data)."""
from homeassistant.const import CONF_HOST
from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.openwrt_ubus import _cleanup_disabled_sensor_devices
from custom_components.openwrt_ubus.const import CONF_ENABLE_ETH_SENSORS, DOMAIN
from custom_components.openwrt_ubus.device_link import via_device_id, with_via_device

HOST = "192.0.2.1"


async def test_links_and_cleanup(hass: HomeAssistant, caplog) -> None:
    entry = MockConfigEntry(domain=DOMAIN, data={CONF_HOST: HOST}, options={CONF_ENABLE_ETH_SENSORS: False})
    entry.add_to_hass(hass)
    other = MockConfigEntry(domain=DOMAIN, data={CONF_HOST: "192.0.2.2"})
    other.add_to_hass(hass)
    reg = dr.async_get(hass)
    main = reg.async_get_or_create(config_entry_id=entry.entry_id, identifiers={(DOMAIN, HOST)}, name="router")
    # the same identifier in another entry must not be taken
    reg.async_get_or_create(config_entry_id=other.entry_id, identifiers={(DOMAIN, f"{HOST}_eth")}, name="fremd")
    assert via_device_id(hass, entry.entry_id, f"{HOST}_eth") is None
    eth = reg.async_get_or_create(config_entry_id=entry.entry_id, identifiers={(DOMAIN, f"{HOST}_eth")},
                                  name="eth", via_device_id=via_device_id(hass, entry.entry_id, HOST))
    ap = reg.async_get_or_create(config_entry_id=entry.entry_id, identifiers={(DOMAIN, f"{HOST}_ap")},
                                 name="ap", via_device_id=via_device_id(hass, entry.entry_id, HOST))
    assert eth.via_device_id == main.id and ap.via_device_id == main.id
    info = with_via_device({"identifiers": {(DOMAIN, f"{HOST}_lan")}, "name": "lan"}, hass, entry.entry_id, f"{HOST}_eth")
    lan = reg.async_get_or_create(config_entry_id=entry.entry_id, **info)
    assert lan.via_device_id == eth.id
    assert with_via_device({"name": "x"}, hass, entry.entry_id, "gibt-es-nicht") == {"name": "x"}

    await _cleanup_disabled_sensor_devices(hass, entry)
    ids = {next(iter(d.identifiers))[1] for d in dr.async_entries_for_config_entry(reg, entry.entry_id)}
    # eth disabled: the interfaces device and its children go, the AP device stays (before: always the eth device)
    assert ids == {HOST, f"{HOST}_ap"}
    assert "deprecated" not in caplog.text

"""Update entity showing new OpenWrt releases."""

from __future__ import annotations

from datetime import timedelta
import logging

from homeassistant.components.update import UpdateDeviceClass, UpdateEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_HOST
from homeassistant.core import HomeAssistant
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import (
    CONF_ENABLE_FIRMWARE_UPDATE,
    CONF_ENABLE_SYSTEM_SENSORS,
    CONF_SYSTEM_SENSOR_TIMEOUT,
    DEFAULT_ENABLE_FIRMWARE_UPDATE,
    DEFAULT_ENABLE_SYSTEM_SENSORS,
    DEFAULT_SYSTEM_SENSOR_TIMEOUT,
    DOMAIN,
)
from .firmware_releases import (
    FirmwareReleaseCoordinator,
    async_get_release_coordinator,
    installed_release,
    latest_release,
    release_series,
)
from .shared_data_manager import SharedDataUpdateCoordinator

_LOGGER = logging.getLogger(__name__)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up the firmware update entity from a config entry."""

    def _option(key: str, default):
        return entry.options.get(key, entry.data.get(key, default))

    # The router device is removed when the system sensors are disabled
    if not _option(CONF_ENABLE_FIRMWARE_UPDATE, DEFAULT_ENABLE_FIRMWARE_UPDATE) or not _option(
        CONF_ENABLE_SYSTEM_SENSORS, DEFAULT_ENABLE_SYSTEM_SENSORS
    ):
        return

    coordinator = SharedDataUpdateCoordinator(
        hass,
        hass.data[DOMAIN][f"data_manager_{entry.entry_id}"],
        ["system_board"],
        f"{DOMAIN}_firmware_{entry.data[CONF_HOST]}",
        timedelta(seconds=_option(CONF_SYSTEM_SENSOR_TIMEOUT, DEFAULT_SYSTEM_SENSOR_TIMEOUT)),
    )
    await coordinator.async_config_entry_first_refresh()

    if installed_release((coordinator.data or {}).get("system_board")) is None:
        _LOGGER.debug("%s does not run an OpenWrt release, no firmware update entity", entry.data[CONF_HOST])
        return

    releases = async_get_release_coordinator(hass)
    async_add_entities([OpenWrtFirmwareUpdate(coordinator, releases)])
    if releases.data is None:
        await releases.async_request_refresh()


class OpenWrtFirmwareUpdate(CoordinatorEntity[SharedDataUpdateCoordinator], UpdateEntity):
    """Installed and latest OpenWrt release. Installing is not supported."""

    _attr_has_entity_name = True
    _attr_device_class = UpdateDeviceClass.FIRMWARE
    _attr_title = "OpenWrt"

    def __init__(self, coordinator: SharedDataUpdateCoordinator, releases: FirmwareReleaseCoordinator) -> None:
        """Initialize the update entity."""
        super().__init__(coordinator)
        self._releases = releases
        host = coordinator.data_manager.entry.data[CONF_HOST]
        board = coordinator.data["system_board"]
        self._attr_unique_id = f"{host}_firmware_update"
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, host)},
            name=board.get("hostname") or f"OpenWrt Router ({host})",
            manufacturer="OpenWrt",
            model=board.get("model", "Router"),
        )

    async def async_added_to_hass(self) -> None:
        """Also follow the shared release list."""
        await super().async_added_to_hass()
        self.async_on_remove(self._releases.async_add_listener(self._handle_coordinator_update))

    @property
    def available(self) -> bool:
        """Return False if either side of the comparison is unknown."""
        return super().available and self._releases.last_update_success and self._releases.data is not None

    @property
    def installed_version(self) -> str | None:
        """Return the installed release."""
        return installed_release((self.coordinator.data or {}).get("system_board"))

    @property
    def latest_version(self) -> str | None:
        """Return the latest release for the installed one."""
        return latest_release(self.installed_version, self._releases.data)

    @property
    def release_url(self) -> str | None:
        """Return the link to the release notes."""
        if (latest := self.latest_version) is None:
            return None
        return f"https://openwrt.org/releases/{release_series(latest)}/notes-{latest}"

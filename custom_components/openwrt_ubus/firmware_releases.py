"""Look up the latest OpenWrt release on the OpenWrt download server."""

from __future__ import annotations

from datetime import timedelta
import logging
import re
from typing import Any

from aiohttp import ClientError, ClientTimeout
from awesomeversion import AwesomeVersion

from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .const import DOMAIN

_LOGGER = logging.getLogger(__name__)

VERSIONS_URL = "https://downloads.openwrt.org/.versions.json"
UPDATE_INTERVAL = timedelta(hours=12)
RETRY_INTERVAL = timedelta(minutes=30)
REQUEST_TIMEOUT = ClientTimeout(total=10)

DATA_RELEASE_COORDINATOR = "firmware_release_coordinator"

# "25.12.6" or "25.12.0-rc5", but not "SNAPSHOT" or "25.12-SNAPSHOT"
_INSTALLED_RE = re.compile(r"^(\d+\.\d+)\.\d+(?:-rc\d+)?$")
_STABLE_RE = re.compile(r"^(\d+\.\d+)\.\d+$")


def release_series(version: Any) -> str | None:
    """Return the series ("25.12") of a release, None for anything else."""
    if not isinstance(version, str) or not (match := _INSTALLED_RE.match(version)):
        return None
    return match.group(1)


def installed_release(board: dict[str, Any] | None) -> str | None:
    """Return the installed OpenWrt release from "system board".

    Snapshots and other distributions have no release to compare with.
    """
    release = (board or {}).get("release")
    if not isinstance(release, dict) or release.get("distribution") != "OpenWrt":
        return None
    version = release.get("version")
    return version if release_series(version) else None


def latest_release(installed: str | None, versions: dict[str, Any] | None) -> str | None:
    """Return the release to offer for the installed one.

    While a series is maintained, stay in it. Once it is neither the stable
    nor the oldstable series, offer the current stable release.
    """
    series = release_series(installed)
    if series is None or not versions:
        return None

    stable = versions.get("stable_version")
    if series not in (release_series(stable), release_series(versions.get("oldstable_version"))):
        # Newer than stable, e.g. a release candidate of the next series
        if release_series(stable) and AwesomeVersion(installed) > AwesomeVersion(stable):
            return installed
        return stable

    candidates = [
        version
        for version in versions.get("versions_list", [])
        if isinstance(version, str) and (match := _STABLE_RE.match(version)) and match.group(1) == series
    ]
    return max(candidates, key=AwesomeVersion, default=None)


class FirmwareReleaseCoordinator(DataUpdateCoordinator[dict[str, Any]]):
    """Fetch the list of OpenWrt releases, shared by all routers."""

    def __init__(self, hass: HomeAssistant) -> None:
        """Initialize the coordinator."""
        super().__init__(
            hass,
            _LOGGER,
            config_entry=None,
            name=f"{DOMAIN}_firmware_releases",
            update_interval=UPDATE_INTERVAL,
        )

    async def _async_update_data(self) -> dict[str, Any]:
        """Fetch the release list."""
        # Do not wait half a day after a failed request
        self.update_interval = RETRY_INTERVAL
        try:
            async with async_get_clientsession(self.hass).get(VERSIONS_URL, timeout=REQUEST_TIMEOUT) as response:
                response.raise_for_status()
                versions = await response.json(content_type=None)
        except (ClientError, TimeoutError, ValueError) as exc:
            raise UpdateFailed(f"Error fetching OpenWrt releases: {exc}") from exc

        if not isinstance(versions, dict) or not release_series(versions.get("stable_version")):
            raise UpdateFailed("Unexpected content in the OpenWrt release list")

        self.update_interval = UPDATE_INTERVAL
        return versions


@callback
def async_get_release_coordinator(hass: HomeAssistant) -> FirmwareReleaseCoordinator:
    """Return the release coordinator shared by all config entries."""
    domain_data = hass.data.setdefault(DOMAIN, {})
    if DATA_RELEASE_COORDINATOR not in domain_data:
        domain_data[DATA_RELEASE_COORDINATOR] = FirmwareReleaseCoordinator(hass)
    return domain_data[DATA_RELEASE_COORDINATOR]

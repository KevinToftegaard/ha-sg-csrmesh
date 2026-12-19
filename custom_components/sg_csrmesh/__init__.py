"""SG LEDDim (CSRmesh): SG Smart Bluetooth-dæmpere direkte i Home Assistant."""
from __future__ import annotations

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform
from homeassistant.core import HomeAssistant, ServiceCall

from .const import CONF_BRIDGE, CONF_DEVICES, CONF_LOCATION, CONF_PASSPHRASE, DOMAIN
from .csrmesh import parse_devices
from .mesh import SGMesh

PLATFORMS = [Platform.LIGHT]

type SGConfigEntry = ConfigEntry[SGMesh]


async def async_setup_entry(hass: HomeAssistant, entry: SGConfigEntry) -> bool:
    conf = {**entry.data, **entry.options}
    mesh = SGMesh(
        hass,
        entry.entry_id,
        conf[CONF_PASSPHRASE],
        int(str(conf[CONF_LOCATION]), 0),
        parse_devices(conf[CONF_DEVICES]),
        conf.get(CONF_BRIDGE) or None,
    )
    await mesh.async_start()
    entry.runtime_data = mesh
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    entry.async_on_unload(entry.add_update_listener(_async_reload))

    if not hass.services.has_service(DOMAIN, "discover"):
        async def _discover(call: ServiceCall) -> None:
            for e in hass.config_entries.async_loaded_entries(DOMAIN):
                await e.runtime_data.async_discover()

        hass.services.async_register(DOMAIN, "discover", _discover)
    return True


async def _async_reload(hass: HomeAssistant, entry: SGConfigEntry) -> None:
    await hass.config_entries.async_reload(entry.entry_id)


async def async_unload_entry(hass: HomeAssistant, entry: SGConfigEntry) -> bool:
    ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if ok:
        await entry.runtime_data.async_stop()
    return ok

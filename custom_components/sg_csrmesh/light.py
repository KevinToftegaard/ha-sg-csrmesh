"""Lys-entiteter for SG LEDDim-dæmpere."""
from __future__ import annotations

from typing import Any

from homeassistant.components.light import ATTR_BRIGHTNESS, ColorMode, LightEntity
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback
from homeassistant.helpers.restore_state import RestoreEntity

from . import SGConfigEntry
from .const import DOMAIN
from .mesh import SGMesh


async def async_setup_entry(hass: HomeAssistant, entry: SGConfigEntry,
                            async_add_entities: AddConfigEntryEntitiesCallback) -> None:
    mesh = entry.runtime_data
    async_add_entities(SGLight(mesh, mesh_id, name) for mesh_id, name in mesh.devices.items())


def _pct_to_ha(pct: int) -> int:
    return max(1, min(255, round(pct * 255 / 100)))


def _ha_to_pct(value: int) -> int:
    return max(1, min(100, round(value * 100 / 255)))


class SGLight(RestoreEntity, LightEntity):
    _attr_has_entity_name = True
    _attr_name = None
    _attr_color_mode = ColorMode.BRIGHTNESS
    _attr_supported_color_modes = {ColorMode.BRIGHTNESS}
    _attr_should_poll = False

    def __init__(self, mesh: SGMesh, mesh_id: int, name: str) -> None:
        self._mesh = mesh
        self._mesh_id = mesh_id
        self._attr_unique_id = f"sg_csrmesh_{mesh.location:04x}_{mesh_id:04x}"
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, f"{mesh.location:04x}_{mesh_id:04x}")},
            name=name,
            manufacturer="SG Armaturen",
            model="LEDDim Smart Push",
        )
        self._attr_is_on = None
        self._level = 100

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        if (last := await self.async_get_last_state()) is not None:
            self._attr_is_on = last.state == "on"
            if (b := last.attributes.get(ATTR_BRIGHTNESS)) is not None:
                self._level = _ha_to_pct(int(b))
        if (state := self._mesh.states.get(self._mesh_id)) is not None:
            self._update(*state)
        self.async_on_remove(self._mesh.add_listener(self._mesh_id, self._on_state))

    @callback
    def _update(self, on: bool, level: int) -> None:
        self._attr_is_on = on
        if level:
            self._level = level

    @callback
    def _on_state(self, on: bool, level: int) -> None:
        self._update(on, level)
        self.async_write_ha_state()

    @property
    def brightness(self) -> int | None:
        return _pct_to_ha(self._level)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        attrs: dict[str, Any] = {"mesh_id": f"0x{self._mesh_id:04X}"}
        if name := self._mesh.names.get(self._mesh_id):
            attrs["sg_name"] = name
        return attrs

    async def async_turn_on(self, **kwargs: Any) -> None:
        level = _ha_to_pct(kwargs[ATTR_BRIGHTNESS]) if ATTR_BRIGHTNESS in kwargs else self._level
        await self._mesh.async_set_level(self._mesh_id, level, on=True)

    async def async_turn_off(self, **kwargs: Any) -> None:
        await self._mesh.async_set_level(self._mesh_id, None, on=False)

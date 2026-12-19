"""Opsætning af SG LEDDim (CSRmesh)."""
from __future__ import annotations

from typing import Any

import voluptuous as vol

from homeassistant.config_entries import ConfigEntry, ConfigFlow, ConfigFlowResult, OptionsFlow
from homeassistant.core import callback
from homeassistant.helpers import selector

from .const import (CONF_BRIDGE, CONF_DEVICES, CONF_LOCATION, CONF_PASSPHRASE, DEFAULT_DEVICES,
                    DEFAULT_LOCATION, DEFAULT_PASSPHRASE, DOMAIN)
from .csrmesh import parse_devices


def _schema(d: dict[str, Any]) -> vol.Schema:
    return vol.Schema({
        vol.Required(CONF_PASSPHRASE, default=d.get(CONF_PASSPHRASE, DEFAULT_PASSPHRASE)): str,
        vol.Required(CONF_LOCATION, default=d.get(CONF_LOCATION, DEFAULT_LOCATION)): str,
        vol.Required(CONF_DEVICES, default=d.get(CONF_DEVICES, DEFAULT_DEVICES)):
            selector.TextSelector(selector.TextSelectorConfig(multiline=True)),
        vol.Optional(CONF_BRIDGE, default=d.get(CONF_BRIDGE, "")): str,
    })


def _validate(user_input: dict[str, Any]) -> dict[str, str]:
    errors: dict[str, str] = {}
    try:
        loc = int(str(user_input[CONF_LOCATION]), 0)
        if not 0 < loc <= 0xFFFF:
            raise ValueError
    except ValueError:
        errors[CONF_LOCATION] = "invalid_location"
    try:
        parse_devices(user_input[CONF_DEVICES])
    except ValueError:
        errors[CONF_DEVICES] = "invalid_devices"
    return errors


class SGConfigFlow(ConfigFlow, domain=DOMAIN):
    VERSION = 1

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            errors = _validate(user_input)
            if not errors:
                loc = int(str(user_input[CONF_LOCATION]), 0)
                await self.async_set_unique_id(f"{loc:04x}")
                self._abort_if_unique_id_configured()
                return self.async_create_entry(title=f"SG-lys (location 0x{loc:04X})", data=user_input)
        return self.async_show_form(step_id="user", data_schema=_schema(user_input or {}), errors=errors)

    async def async_step_bluetooth(self, discovery_info) -> ConfigFlowResult:
        await self.async_set_unique_id(DOMAIN + "_bt")
        if self._async_current_entries():
            return self.async_abort(reason="already_configured")
        return await self.async_step_user()

    @staticmethod
    @callback
    def async_get_options_flow(entry: ConfigEntry) -> OptionsFlow:
        return SGOptionsFlow()


class SGOptionsFlow(OptionsFlow):
    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            errors = _validate(user_input)
            if not errors:
                return self.async_create_entry(data=user_input)
        current = {**self.config_entry.data, **self.config_entry.options}
        return self.async_show_form(step_id="init", data_schema=_schema(user_input or current), errors=errors)

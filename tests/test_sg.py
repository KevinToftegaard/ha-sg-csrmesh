from unittest.mock import AsyncMock, patch
import pytest
from homeassistant.core import HomeAssistant
from pytest_homeassistant_custom_component.common import MockConfigEntry
from custom_components.sg_csrmesh import csrmesh as c
from custom_components.sg_csrmesh.const import DOMAIN

DEVICES = "Stue = 0x8011\nKøkken = 0x8012\nGang = 0x8013"


def frame_from(src, plain):
    k = c.network_key("1234")
    seq3 = (77).to_bytes(3, "little"); s2 = src.to_bytes(2, "little")
    pl = c._aes_ofb(k, seq3, s2, plain)
    return seq3 + s2 + pl + c._mac(k, seq3, s2, pl) + b"\x03"


async def test_setup_and_state(hass: HomeAssistant):
    entry = MockConfigEntry(domain=DOMAIN, data={"passphrase": "1234", "location": "0x1A2B",
                                                 "devices": DEVICES, "bridge": ""}, unique_id="1a2b")
    entry.add_to_hass(hass)
    captured = {}
    def fake_register(hass_, cb, matcher, mode):
        captured["cb"] = cb
        return lambda: None
    with patch("custom_components.sg_csrmesh.mesh.bluetooth.async_register_callback", fake_register), \
         patch("custom_components.sg_csrmesh.mesh.SGMesh._initial_poll", AsyncMock()):
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()
    states = [s.entity_id for s in hass.states.async_all("light")]
    print(states)
    assert len(states) == 3
    mesh = entry.runtime_data
    # status from Køkken 0x8012: on, 56%
    plain = bytes.fromhex("0080ff051a2b0138010013")
    mesh._handle_frame(frame_from(0x8012, plain))
    await hass.async_block_till_done()
    st = hass.states.get("light.kokken")
    print(st)
    assert st.state == "on" and st.attributes["brightness"] == round(56 * 255 / 100)
    # 100 uden forudgående dæmpning op = slukket (Push melder 100 ved sluk)
    mesh._handle_frame(frame_from(0x8012, bytes.fromhex("0080ff051a2b0164000013")))
    await hass.async_block_till_done()
    assert hass.states.get("light.kokken").state == "off"
    sent = []
    async def fake_send(payloads, avoid=None):
        sent.extend(payloads)
        # Simulér dæmperens svar (Push melder 100 - niveau)
        for p in payloads:
            if p[2:4] == b"\xff\x03":
                mesh_id = int.from_bytes(p[0:2], "little")
                level = p[7] if p[6] else 0
                mesh._set_state(mesh_id, level > 0, level)
    mesh._send = fake_send
    await hass.services.async_call("light", "turn_off", {"entity_id": "light.kokken"}, blocking=True)
    assert hass.states.get("light.kokken").state == "off"
    await hass.services.async_call("light", "turn_on", {"entity_id": "light.kokken", "brightness": 102}, blocking=True)
    print([p.hex() for p in sent])
    assert sent[-2][4:8] == bytes.fromhex("1a2b0128")
    assert hass.states.get("light.kokken").attributes["brightness"] == 102
    await hass.services.async_call("light", "turn_on", {"entity_id": "light.kokken"}, blocking=True)
    assert sent[-2][7] == 40
    assert await hass.config_entries.async_unload(entry.entry_id)


async def test_config_flow(hass: HomeAssistant):
    r = await hass.config_entries.flow.async_init(DOMAIN, context={"source": "user"})
    assert r["type"] == "form"
    r = await hass.config_entries.flow.async_configure(r["flow_id"], {"passphrase": "1234", "location": "nope", "devices": "x"})
    assert r["errors"] == {"location": "invalid_location", "devices": "invalid_devices"}
    with patch("custom_components.sg_csrmesh.async_setup_entry", AsyncMock(return_value=True)):
        r = await hass.config_entries.flow.async_configure(r["flow_id"], {"passphrase": "1234", "location": "0x1A2B", "devices": DEVICES, "bridge": ""})
    assert r["type"] == "create_entry", r

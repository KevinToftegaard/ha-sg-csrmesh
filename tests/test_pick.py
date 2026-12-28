from types import SimpleNamespace as NS
from unittest.mock import patch
from custom_components.sg_csrmesh.mesh import SGMesh

async def test_pick_avoids_target(hass):
    m = SGMesh(hass, "x", "1234", 0x1A2B, {0xF41F: "A", 0x838C: "B"}, None)
    m.names = {0xF41F: "@MK8185"}
    infos = [NS(address="00:01:C2:19:81:85", name="@MK8185", rssi=-55, service_uuids=[], source="p", device="d8185"),
             NS(address="00:01:C2:19:6D:54", name="@MK6D54", rssi=-73, service_uuids=[], source="p", device="d6d54")]
    with patch("custom_components.sg_csrmesh.mesh.bluetooth.async_discovered_service_info", return_value=infos):
        assert m._pick_bridge(0xF41F) == "d6d54"
        assert m._pick_bridge(0x838C) == "d8185"
        assert m._pick_bridge(None) == "d8185"


async def test_retry_other_bridge(hass):
    m = SGMesh(hass, "x", "1234", 0x1A2B, {0x838C: "B"}, None)
    infos = [NS(address="00:01:C2:19:6D:54", name="@MK6D54", rssi=-55, service_uuids=[], source="p", device="d6d54"),
             NS(address="00:01:C2:19:81:85", name="@MK8185", rssi=-64, service_uuids=[], source="p", device="d8185")]
    used = []

    class FakeClient:
        def __init__(self, addr):
            self.address = addr
            self.is_connected = True

    async def fake_send(payloads, avoid=None):
        dev = m._pick_bridge(avoid)
        used.append(dev)
        m._client = FakeClient("00:01:C2:19:6D:54" if dev == "d6d54" else "00:01:C2:19:81:85")
        if dev == "d8185":
            m._set_state(0x838C, True, 50)

    m._send = fake_send
    with patch("custom_components.sg_csrmesh.mesh.bluetooth.async_discovered_service_info", return_value=infos), \
         patch("custom_components.sg_csrmesh.mesh.asyncio.wait_for", side_effect=_fast_wait):
        await m.async_set_level(0x838C, 50, on=True)
    assert used == ["d6d54", "d8185"]
    assert m._bad_bridges[0x838C] == {"00:01:C2:19:6D:54"}


async def _fast_wait(aw, timeout):
    import asyncio
    async with asyncio.timeout(0.05):
        return await aw

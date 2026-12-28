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

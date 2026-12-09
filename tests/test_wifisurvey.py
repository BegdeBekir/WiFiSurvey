import json
import os

import pytest

from wifisurvey import _wifi as wifi
from wifisurvey import _wificap as cap
from wifisurvey import cli

DATA = os.path.join(os.path.dirname(__file__), "data")
LAB = os.path.join(DATA, "wifi_lab.pcap")


def frames(name="wifi_lab.pcap"):
    return [f for f in (cap.decode(*p) for p in cap.read_file(os.path.join(DATA, name))) if f]


def run(tmp_path, *argv):
    out = tmp_path / "r.json"
    assert cli.main(["--pcap", LAB, "-q", "-o", str(out), "--format", "json"] + list(argv)) == 0
    return json.loads(out.read_text(encoding="utf-8"))


def checks(report):
    return sorted({f["check"] for f in report["findings"]})


def test_inventory(tmp_path):
    r = run(tmp_path)
    by = {(x["ssid"], x["security"]): x for x in r["results"]}
    assert len(r["results"]) == 12
    assert by[("CORP-5G", "WPA3-SAE")]["generation"] == "Wi-Fi 6 (802.11ax)" and by[("CORP-5G", "WPA3-SAE")]["band"] == "5"
    assert by[("PRINTER-SETUP", "WPA2-PSK")]["wps"] == "yes"
    assert by[("CORP-EAP", "WPA2-Enterprise")]["clients"] == 1
    assert by[("OLD-WEP", "WEP")]["generation"] == "802.11g"
    assert r["results"][-1]["band"] == "5"                        # sorted by band, then channel


def test_findings(tmp_path):
    r = run(tmp_path)
    assert checks(r) == ["wifi-hidden-ssid"]
    f = r["findings"][0]
    assert f["evidence"]["ssid"] == "HIDDEN-OPS"


def test_ssid_filter_and_country(tmp_path):
    r = run(tmp_path, "--ssid", "CORP-5G", "--country", "DE")
    assert [x["ssid"] for x in r["results"]] == ["CORP-5G"]


def test_overlap_adhoc_legacy():
    import struct
    from wifisurvey import _dot11 as d11
    def beacon(bssid, ssid, ch, cap_info, rates):
        body = struct.pack("<QHH", 0, 100, cap_info) + bytes([0, len(ssid)]) + ssid + bytes([1, len(rates)]) + rates + bytes([3, 1, ch])
        return d11.Frame(0, 8, 0, "ff:ff:ff:ff:ff:ff", bssid, bssid, body)
    bss = wifi.bss_table([beacon("00:11:22:33:44:55", b"OLD-B", 3, 0x0001, b"\x82\x84\x8b\x96"),
                          beacon("02:11:22:33:44:66", b"PEER", 6, 0x0002, b"\x82\x84\x8b\x96\x0c\x6c")])
    class A:
        country = "TR"
    got = sorted(f.check for f in cli.findings(bss, A()))
    assert got == ["wifi-adhoc-network", "wifi-legacy-80211b", "wifi-overlapping-channel"]


def test_no_input_is_an_error():
    with pytest.raises(SystemExit):
        cli.main(["--pcap", os.path.join(DATA, "missing.pcap"), "-q"])

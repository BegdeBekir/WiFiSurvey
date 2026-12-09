"""WiFiSurvey — every wireless network in range, by listening only.

A monitor-mode adapter hops 2.4, 5 and 6 GHz channels (or a pcap is read) and every access point becomes one row:
SSID, BSSID, band, channel and width, Wi-Fi generation (802.11a/b/g, n / Wi-Fi 4, ac / Wi-Fi 5, ax / Wi-Fi 6 / 6E,
be / Wi-Fi 7), security (Open, WEP, WPA, WPA2, WPA3, OWE, Enterprise), PMF, WPS, roaming (802.11r/k/v), vendor hints,
signal and clients. Findings cover the survey itself: hidden networks, ad-hoc and mesh networks, 802.11b-only rates,
non-standard 2.4 GHz channels and a regulatory country that is not the one expected. The deeper checks per subject
live in the sibling tools (WiFiCrypto, WPSAudit, EnterpriseWiFiAudit, RogueAPDetect, ClientProbeAudit,
WiFiAttackDetect), which read the same capture."""
from __future__ import annotations

import asyncio

from . import __version__
from . import _core as core
from . import _wifi as wifi
from . import _wificap as cap

COLUMNS = [("ssid", "SSID"), ("bssid", "BSSID"), ("band", "BAND"), ("channel", "CH"), ("width", "MHZ"), ("generation", "STANDARD"),
           ("security", "SECURITY"), ("pmf", "PMF"), ("wps", "WPS"), ("signal", "DBM"), ("clients", "CLIENTS"), ("vendor", "VENDOR")]


def row(b: dict, show: bool) -> dict:
    s = b["security"]
    return {"ssid": b["ssid"] or "<hidden>", "bssid": b["bssid"], "hidden": b["hidden"], "band": b["band"], "channel": b["channel"],
            "width": b["width"], "generation": b["generation"], "security": s["label"], "akm": s["akm"], "pairwise": s["pairwise"],
            "group": s["group"], "pmf": s["pmf"] if not s["open"] and not s["wep"] else "",
            "wps": "yes" if b["wps"] else "", "signal": b["signal"], "clients": len(b["clients"]), "client_macs": b["clients"],
            "vendor": b["vendor"], "roaming": b["roaming"], "country": b["ie"].get("country", ""), "beacons": b["beacons"],
            "random_bssid": b["random_bssid"], "adhoc": b["ibss"], "mesh": b["ie"].get("mesh", False),
            "wifi7_mlo": b["ie"].get("multi_link", False), "hotspot20": b["ie"].get("hs20", False),
            "load": b["ie"].get("bss_load")}


def findings(bss: dict, args) -> list:
    out = []
    expect = (args.country or "").upper()

    def add(b, check, title, sev, detail, ev, fix):
        out.append(core.Finding(wifi.label(b), None, check, title, sev, detail, ev, fix))

    for b in bss.values():
        if b["hidden"] and not b["by_design_hidden"]:
            add(b, "wifi-hidden-ssid", "Hidden network %s" % (b["ssid"] and "'%s' (name recovered)" % b["ssid"] or "on %s" % b["bssid"]), "low",
                "The access point leaves its name out of beacons. Hiding does not protect the network: every client that joins "
                "or looks for it sends the name in clear text%s, and clients configured for hidden networks probe for them "
                "everywhere, which lets a fake access point lure them." % (
                    " — this capture already recovered it" if b["ssid"] else ""),
                {"bssid": b["bssid"], "ssid": b["ssid"], "channel": b["channel"]},
                "Broadcast the SSID and rely on WPA3 / 802.1X for protection; remove 'connect even if not broadcasting' from client profiles.")
        if b["ibss"]:
            add(b, "wifi-adhoc-network", "Ad-hoc (IBSS) network '%s'" % b["ssid"], "medium",
                "A device runs a peer-to-peer ad-hoc network: it bridges the air directly to a host, outside access point "
                "controls, and ad-hoc networks rarely use strong security (here: %s)." % b["security"]["label"],
                {"bssid": b["bssid"], "ssid": b["ssid"], "security": b["security"]["label"]},
                "Find the device (strongest signal) and disable ad-hoc networking; block IBSS by policy on managed clients.")
        if b["ie"].get("mesh"):
            add(b, "wifi-mesh-network", "802.11s mesh network '%s'" % b["ssid"], "low",
                "A device announces an 802.11s mesh. Mesh peers forward traffic between each other without passing the wired "
                "network's controls; check that it is a sanctioned product.",
                {"bssid": b["bssid"], "ssid": b["ssid"]}, "Confirm the mesh belongs to the managed WLAN; otherwise locate and remove it.")
        rates = b["ie"].get("rates") or []
        if b["band"] == "2.4" and rates and max(rates) <= 11:
            add(b, "wifi-legacy-80211b", "802.11b-only rates on '%s'" % (b["ssid"] or b["bssid"]), "low",
                "The network offers only 1-11 Mbit/s DSSS rates: an 802.11b-era device, usually long out of support (and "
                "usually limited to WEP or WPA-TKIP). Its clients also slow the whole channel down.",
                {"bssid": b["bssid"], "rates": rates}, "Replace the device; disable 802.11b rates (minimum 12 Mbit/s) on the rest.")
        if b["band"] == "2.4" and b["channel"] and b["channel"] not in (1, 6, 11, 13, 14) and not b["ibss"]:
            add(b, "wifi-overlapping-channel", "'%s' uses overlapping 2.4 GHz channel %d" % (b["ssid"] or b["bssid"], b["channel"]), "info",
                "Channels other than 1, 6 and 11 (1, 5, 9, 13 where 13 is allowed) overlap their neighbours and degrade every "
                "network around — typical of unmanaged consumer access points.",
                {"bssid": b["bssid"], "channel": b["channel"]}, "Use channels 1 / 6 / 11 (or a managed RF plan).")
        country = b["ie"].get("country", "")
        if expect and country and country.upper() != expect:
            add(b, "wifi-country-mismatch", "'%s' announces regulatory country %s, not %s" % (b["ssid"] or b["bssid"], country, expect), "low",
                "The access point is configured for another regulatory domain: often an imported or unmanaged device, and "
                "possibly transmitting on channels or power levels not allowed here.",
                {"bssid": b["bssid"], "country": country, "expected": expect}, "Set the correct country code or remove the device.")
    return out


def summary_rows(bss: dict) -> list:
    rows = list(bss.values())
    rows.sort(key=lambda b: ({"2.4": 0, "5": 1, "6": 2}.get(b["band"], 3), b["channel"] or 0, (b["ssid"] or "~").lower(), b["bssid"]))
    return rows


async def run(args) -> int:
    report = core.Report("wifisurvey", __version__, targets=1)
    try:
        frames, where = await asyncio.to_thread(cap.gather, args, "wifisurvey", core)
    except cap.CaptureError as e:
        raise core.TargetError(str(e))
    except (OSError, ValueError) as e:
        raise core.TargetError("cannot read %s: %s" % (args.pcap, e))
    bss = {k: b for k, b in wifi.bss_table(frames).items() if wifi.selected(b, args.ssid)}
    if args.min_signal is not None:
        bss = {k: b for k, b in bss.items() if b["signal"] is None or b["signal"] >= args.min_signal}
    report.findings = findings(bss, args)
    report.results = [row(b, args.show_secrets) for b in summary_rows(bss)]
    if not bss:
        core.info("wifisurvey: no access point seen in %s" % where, args.quiet)
    else:
        bands = {}
        for b in bss.values():
            bands[b["band"] or "?"] = bands.get(b["band"] or "?", 0) + 1
        core.info("wifisurvey: %d access point(s), %d network name(s); %s" % (
            len(bss), len({b["ssid"] for b in bss.values()}), ", ".join("%s GHz: %d" % kv for kv in sorted(bands.items()))), args.quiet)
    core.write_report(report, args, COLUMNS)
    return 0


def parser():
    p = core.base_parser("wifisurvey", "Listen on a monitor-mode adapter (or read a pcap) and list every wireless network in range: "
                         "band, channel, width, 802.11 generation (a/b/g/n/ac/ax/be), security, PMF, WPS, roaming, vendor, "
                         "signal and clients. Sends nothing.", __version__,
                         epilog="examples:\n  sudo wifisurvey --monitor wlan0 --duration 120 -o survey.json\n"
                                "  sudo wifisurvey -i wlan0mon --bands 2.4,5,6\n  wifisurvey --pcap airodump-01.cap -o survey.md")
    cap.add_capture_args(p, duration=90)
    g = p.add_argument_group("survey")
    g.add_argument("--country", metavar="CC", help="expected regulatory country (e.g. TR, DE, US): others are reported")
    g.add_argument("--min-signal", type=int, metavar="DBM", help="ignore access points weaker than this (e.g. -80)")
    p.set_defaults(no_targets_ok=True)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)

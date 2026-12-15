"""Regresión de seguridad v3.3.2: datos del AP (SSID) en netsh, mapa HTML y PowerShell.

Ejecutar: python -B -m unittest discover -s tests -v
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import WirelessAuditPro as wa  # noqa: E402

HOSTILE_SSIDS = ["*", "Corp*", "?", "a b\" name=*", "<img src=x onerror=alert(1)>"]


def _completed(stdout: str = "", code: int = 0) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=[], returncode=code, stdout=stdout, stderr="")


class NetshProfileTests(unittest.TestCase):
    def test_profile_name_has_fixed_alphabet(self):
        for ssid in HOSTILE_SSIDS:
            self.assertRegex(wa.AttackCore.profile_name(ssid), r"^WirelessAudit_[0-9a-f]{16}$")

    def test_profile_xml_keeps_ssid_only_in_ssidconfig(self):
        xml = wa.AttackCore._build_profile("Corp*", "pw<&", "WPA2-Personal")
        name = wa.AttackCore.profile_name("Corp*")
        self.assertIn(f"<name>{name}</name>", xml.splitlines()[2])
        self.assertIn("<hex>" + "Corp*".encode().hex() + "</hex>", xml)
        self.assertIn("<keyMaterial>pw&lt;&amp;</keyMaterial>", xml)

    def test_ssid_never_reaches_netsh_arguments(self):
        for ssid in HOSTILE_SSIDS:
            calls: list[list[str]] = []

            def fake_run(args, timeout=None):
                calls.append(list(args))
                if args[:4] == ["netsh", "wlan", "show", "interfaces"]:
                    return _completed("    Perfil : Oficina\n    Estado : desconectado\n")
                return _completed()

            with self.subTest(ssid=ssid), patch.object(wa, "run_console", side_effect=fake_run), \
                    patch.object(wa, "CONNECT_SLEEP", 0):
                self.assertFalse(wa.AttackCore.test_credential(ssid, "password1", "WPA2-Personal"))
                netsh_args = [arg for call in calls if call and call[0] == "netsh" for arg in call]
                self.assertFalse([a for a in netsh_args if a.startswith(("name=", "ssid=")) and
                                  any(c in a for c in "*?\"<")], netsh_args)
                self.assertNotIn("export", netsh_args)
                deleted = [c for c in calls if c[:4] == ["netsh", "wlan", "delete", "profile"]]
                self.assertEqual(deleted, [["netsh", "wlan", "delete", "profile",
                                            "name=" + wa.AttackCore.profile_name(ssid)]])
                self.assertIn(["netsh", "wlan", "connect", "name=Oficina"], calls)

    def test_wildcard_previous_profile_is_not_reconnected(self):
        with patch.object(wa, "run_console", return_value=_completed("    Profile : Lab*\n")):
            self.assertEqual(wa.AttackCore._current_profile(), "")

    def test_autoconnect_of_saved_profile_is_not_a_valid_password(self):
        # The analyst already has a saved profile ("MiRedGuardada") with the real
        # key for the target SSID. The candidate password is wrong, but during
        # CONNECT_SLEEP Windows auto-connects with that saved profile: the link is
        # up and the SSID matches. The result must still be False, because the
        # active profile is not the candidate.
        ssid = "CorpWiFi"
        candidate = wa.AttackCore.profile_name(ssid)

        def fake_run(args, timeout=None):
            if args[:4] == ["netsh", "wlan", "show", "interfaces"]:
                return _completed(f"    Perfil : MiRedGuardada\n    Estado : conectado\n    SSID : {ssid}\n")
            return _completed()

        with patch.object(wa, "run_console", side_effect=fake_run), patch.object(wa, "CONNECT_SLEEP", 0):
            self.assertFalse(wa.AttackCore.test_credential(ssid, "wrong-password", "WPA2-Personal"))

    def test_candidate_profile_connected_is_a_valid_password(self):
        ssid = "CorpWiFi"
        candidate = wa.AttackCore.profile_name(ssid)

        def fake_run(args, timeout=None):
            if args[:4] == ["netsh", "wlan", "show", "interfaces"]:
                return _completed(f"    Perfil : {candidate}\n    Estado : conectado\n    SSID : {ssid}\n")
            return _completed()

        with patch.object(wa, "run_console", side_effect=fake_run), patch.object(wa, "CONNECT_SLEEP", 0):
            self.assertTrue(wa.AttackCore.test_credential(ssid, "right-password", "WPA2-Personal"))


class WardriveMapTests(unittest.TestCase):
    def _page(self, ssid: str) -> str:
        feature = {"type": "Feature", "geometry": {"type": "Point", "coordinates": [-90.5, 14.6]},
                   "properties": {"ssid": ssid, "bssid": "02:00:00:00:00:01", "auth": "WPA2",
                                  "cipher": "CCMP", "channel": 6, "rssi": -40}}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "map.html"
            wa.WardriveExporter._write_html(path, [feature], 7)
            return path.read_text(encoding="utf-8")

    def test_ssid_is_not_html_in_popup(self):
        page = self._page("<img src=x onerror=alert(1)>")
        self.assertNotIn("<img", page)
        self.assertNotIn("bindPopup(`", page)
        self.assertIn("textContent", page)

    def test_ssid_cannot_close_script_or_open_comment(self):
        page = self._page("</script><!--<script>")
        script = page.split("const features=", 1)[1].split(";", 1)[0]
        self.assertNotRegex(script, r"[<>&]")
        self.assertEqual(json.loads(script)[0]["properties"]["ssid"], "</script><!--<script>")

    def test_leaflet_has_sri_and_page_has_csp(self):
        page = self._page("Oficina")
        self.assertIn(f"integrity='{wa.LEAFLET_JS_SRI}'", page)
        self.assertIn(f"integrity='{wa.LEAFLET_CSS_SRI}'", page)
        self.assertRegex(page, r"Content-Security-Policy' content=\"default-src 'none'")


class PowerShellLiteralTests(unittest.TestCase):
    NAMES = ["Wi-Fi'; New-Item PWN1 -ItemType File; '",
             "Wi-Fi’; New-Item PWN2 -ItemType File; ‘",
             "Wi-Fi‚; New-Item PWN3 -ItemType File; ‛"]

    def test_every_single_quote_variant_is_doubled(self):
        for quote in wa.PS_SINGLE_QUOTES:
            self.assertEqual(wa.ps_literal_body(f"a{quote}b"), f"a{quote}{quote}b")
        self.assertEqual(wa.ps_literal_body("a\r\nb\x00"), "ab")

    @unittest.skipUnless(shutil.which("powershell") or shutil.which("pwsh"), "PowerShell no disponible")
    def test_real_powershell_does_not_execute_adapter_name(self):
        for shell in filter(None, (shutil.which("powershell"), shutil.which("pwsh"))):
            for name in self.NAMES:
                with self.subTest(shell=shell, name=name), tempfile.TemporaryDirectory() as tmp:
                    command = f"Write-Output '{wa.ps_literal_body(name)}'"
                    done = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-Command", command],
                                          cwd=tmp, capture_output=True, text=True, encoding="utf-8", timeout=60)
                    self.assertEqual(done.returncode, 0, done.stderr)
                    self.assertEqual(list(Path(tmp).iterdir()), [])


if __name__ == "__main__":
    unittest.main()

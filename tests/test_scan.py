import importlib.util
import json
import os
import select
import signal
import stat
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("mellow_scan", ROOT / "bin" / "scan.py")
scan = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(scan)


def write_script(directory, name, body):
    path = directory / name
    path.write_text(textwrap.dedent(body), encoding="utf-8")
    path.chmod(0o700)
    return str(path)


class RangeTests(unittest.TestCase):
    def test_accepts_host_cidr_and_span(self):
        self.assertEqual(scan.expand_range("192.0.2.10")[1], ["192.0.2.10"])
        raw, hosts = scan.expand_range("192.0.2.0/24")
        self.assertEqual(raw, "192.0.2.0/24")
        self.assertEqual(len(hosts), 254)
        self.assertNotIn("192.0.2.0", hosts)
        self.assertNotIn("192.0.2.255", hosts)
        self.assertEqual(scan.expand_range("192.0.2.1-192.0.2.3")[1], ["192.0.2.1", "192.0.2.2", "192.0.2.3"])

    def test_rejects_unsafe_ranges(self):
        for text in ("gateway.example", "2001:db8::1", "10.0.0.0/16", "-192.0.2.1", "192.0.2.1;id", "127.0.0.1", "169.254.1.1"):
            with self.assertRaises(scan.ScanError):
                scan.expand_range(text)
        start = 0x0A000000
        end = start + 1024
        text = "%s-%s" % (scan.ipaddress.IPv4Address(start), scan.ipaddress.IPv4Address(end))
        with self.assertRaises(scan.ScanError):
            scan.expand_range(text)


class StateTests(unittest.TestCase):
    def sample(self):
        return {
            "scannedAt": "2026-11-22T14:03:00Z",
            "range": "192.0.2.0/30",
            "total": 2,
            "done": 2,
            "alive": 1,
            "partial": False,
            "hosts": [{
                "ip": "192.0.2.1",
                "alive": True,
                "ms": 4,
                "mac": "00:00:5e:00:00:01",
                "vendor": "Documentation",
                "hostname": "gateway.example",
                "hostnameSource": "dns",
                "ports": [80],
            }, {
                "ip": "192.0.2.2",
                "alive": False,
                "ms": None,
                "mac": "",
                "vendor": "",
                "hostname": "",
                "hostnameSource": "",
                "ports": [],
            }],
        }

    def test_demo_fixture_matches_the_saved_scan_schema(self):
        document = json.loads((ROOT / "demo" / "fixtures" / "example.json").read_text(encoding="utf-8"))
        loaded = scan.validate_document(document)
        self.assertEqual(loaded["range"], "192.0.2.0/24")
        self.assertEqual(loaded["alive"], 6)
        self.assertTrue(all(host["ip"].startswith("192.0.2.") for host in loaded["hosts"]))

    def test_round_trip_mode_and_rejections(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            self.assertIsNone(scan.load_state(home))
            scan.store_state(home, self.sample())
            path = home / ".local" / "state" / "mellow-ip-scan" / "last-scan.json"
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(scan.load_state(home)["alive"], 1)
            path.write_bytes(b"x" * (scan.MAX_STATE + 1))
            os.chmod(path, 0o600)
            with self.assertRaises(scan.ScanError):
                scan.load_state(home)
            path.unlink()
            self.assertIsNone(scan.load_state(home))

    def test_symlink_write_does_not_follow(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            victim = home / "victim"
            victim.write_text("must survive", encoding="utf-8")
            scan.store_state(home, self.sample())
            state = home / ".local" / "state" / "mellow-ip-scan" / "last-scan.json"
            state.unlink()
            state.symlink_to(victim)
            scan.store_state(home, self.sample())
            self.assertEqual(victim.read_text(encoding="utf-8"), "must survive")
            self.assertFalse(state.is_symlink())
            self.assertEqual(stat.S_IMODE(state.stat().st_mode), 0o600)

    def test_fifo_read_does_not_hang(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            scan.store_state(home, self.sample())
            state = home / ".local" / "state" / "mellow-ip-scan" / "last-scan.json"
            state.unlink()
            os.mkfifo(state)
            signal.alarm(2)
            try:
                self.assertIsNone(scan.load_state(home))
            finally:
                signal.alarm(0)
            self.assertFalse(state.exists())


class TextTests(unittest.TestCase):
    def test_markup_hostname_is_unresolved(self):
        self.assertEqual(scan.accept_hostname('<img src="http://127.0.0.1/x">'), "")
        self.assertEqual(scan.accept_vendor("ACME <b>Corp</b>"), "ACME bCorp/b")

    def test_csv_formula_prefix(self):
        self.assertTrue(scan.csv_cell("=cmd").startswith('"\''))
        self.assertTrue(scan.csv_cell("+1").startswith('"\''))
        self.assertIn('""', scan.csv_cell('say "hi"'))


class ScanTests(unittest.TestCase):
    def test_fake_ping_and_absolute_default(self):
        self.assertEqual(scan.PING_BIN, "/usr/bin/ping")
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            ping = write_script(directory, "ping", """\
                #!/usr/bin/python3
                import sys
                ip = sys.argv[-1]
                if ip.endswith(".1"):
                    print("64 bytes from %s: icmp_seq=1 ttl=64 time=1.25 ms" % ip)
                    raise SystemExit(0)
                raise SystemExit(1)
            """)
            getent = write_script(directory, "getent", """\
                #!/usr/bin/python3
                import sys
                ip = sys.argv[-1]
                if ip.endswith(".1"):
                    print("%s gateway.example" % ip)
                raise SystemExit(0)
            """)
            oui = directory / "oui.txt"
            oui.write_text("00005E     (base 16)            Documentation Network\n", encoding="utf-8")
            arp = directory / "arp"
            arp.write_text("192.0.2.1 0x1 0x2 00:00:5e:00:00:01 * eth0\n", encoding="utf-8")
            lines = []
            doc = scan.scan_hosts(
                "192.0.2.1-192.0.2.2",
                "80",
                False,
                ping_bin=ping,
                nc_bin="",
                getent_bin=getent,
                avahi_bin="",
                ip_bin="/no/such/ip",
                oui_path=str(oui),
                arp_path=str(arp),
                emit_fn=lines.append,
            )
            self.assertEqual(doc["alive"], 1)
            live = [row for row in doc["hosts"] if row["alive"]][0]
            self.assertEqual(live["ms"], 1)
            self.assertEqual(live["hostname"], "gateway.example")
            self.assertEqual(live["hostnameSource"], "dns")
            self.assertEqual(live["mac"], "00:00:5e:00:00:01")
            self.assertEqual(live["vendor"], "Documentation Network")
            self.assertTrue(all(len(json.dumps(line, separators=(",", ":"))) <= 1024 for line in lines))

    def test_output_cap_rejects_a_flood(self):
        with tempfile.TemporaryDirectory() as tmp:
            flood = write_script(Path(tmp), "flood", """\
                #!/usr/bin/python3
                print("x" * 20000)
            """)
            with self.assertRaises(scan.ScanError):
                scan.run_capped([flood], 2, 1024)

    def test_cli_refuses_a_wide_range_without_ping(self):
        proc = subprocess.Popen(
            [sys.executable, "-I", "-S", str(ROOT / "bin" / "scan.py"), "scan"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        proc.stdin.write(b'{"range":"10.0.0.0/16"}\n')
        proc.stdin.close()
        ready, _, _ = select.select([proc.stdout], [], [], 5)
        self.assertTrue(ready)
        out = os.read(proc.stdout.fileno(), 4096)
        proc.stdout.close()
        self.assertEqual(proc.wait(timeout=2), 1)
        self.assertIn(b"1024", out)


class DetectTests(unittest.TestCase):
    def test_prefers_a_private_lan_over_a_tunnel_and_docker(self):
        with tempfile.TemporaryDirectory() as tmp:
            ip = write_script(Path(tmp), "ip", """\
                #!/usr/bin/python3
                import sys
                args = sys.argv[1:]
                if "route" in args:
                    print('[{"dst":"default","dev":"tun0","prefsrc":"10.8.0.2","gateway":"10.8.0.1"}]')
                else:
                    print('[{"ifname":"tun0","addr_info":[{"family":"inet","local":"10.8.0.2","prefixlen":32}]},{"ifname":"docker0","addr_info":[{"family":"inet","local":"172.17.0.1","prefixlen":24}]},{"ifname":"eth0","addr_info":[{"family":"inet","local":"10.1.0.8","prefixlen":16}]},{"ifname":"wlan0","addr_info":[{"family":"inet","local":"192.168.4.20","prefixlen":24}]}]')
                raise SystemExit(0)
            """)
            self.assertEqual(scan.detect_range(ip), "192.168.4.0/24")

    def test_prefers_the_default_route_lan(self):
        with tempfile.TemporaryDirectory() as tmp:
            ip = write_script(Path(tmp), "ip", """\
                #!/usr/bin/python3
                import sys
                args = sys.argv[1:]
                if "route" in args:
                    print('[{"dst":"default","dev":"wlan0","prefsrc":"192.168.1.20","gateway":"192.168.1.1"}]')
                else:
                    print('[{"ifname":"eth0","addr_info":[{"family":"inet","local":"10.20.0.4","prefixlen":24}]},{"ifname":"wlan0","addr_info":[{"family":"inet","local":"192.168.1.20","prefixlen":24}]}]')
                raise SystemExit(0)
            """)
            self.assertEqual(scan.detect_range(ip), "192.168.1.0/24")


class PacketTests(unittest.TestCase):
    def test_magic_packet_and_broadcast(self):
        packet = scan.magic_packet("00:00:5E:00:00:01")
        self.assertEqual(packet[:6], b"\xff" * 6)
        self.assertEqual(len(packet), 102)
        self.assertEqual(packet[6:12], bytes.fromhex("00005e000001"))
        self.assertEqual(scan.broadcast_of("192.0.2.0/24"), "192.0.2.255")
        with self.assertRaises(scan.ScanError):
            scan.magic_packet("not-a-mac")


class ToolTests(unittest.TestCase):
    def test_names_only_the_missing_pieces(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            present = root / "bin"
            present.mkdir()
            for name in ("ping", "ip", "getent", "nc", "wl-copy", "avahi-resolve-address"):
                path = present / name
                path.write_text("#!/bin/sh\n", encoding="utf-8")
                path.chmod(0o755)
            oui = root / "oui.txt"
            oui.write_text("00:00:5E\n", encoding="utf-8")
            arp = root / "arp"
            arp.write_text("IP address\n", encoding="utf-8")
            bins = [str(present / name) for name in ("ping", "ip", "getent", "nc", "wl-copy", "avahi-resolve-address")]
            self.assertEqual(scan.tool_gaps(
                ping=bins[0], ip_bin=bins[1], arp=str(arp), oui=str(oui),
                nc_bins=(bins[3],), getent=bins[2], avahi_bins=(bins[5],), copy=bins[4],
            ), [])
            self.assertEqual(scan.tool_gaps(
                ping=bins[0], ip_bin=str(root / "missing-ip"), arp=str(arp), oui=str(root / "no-oui"),
                nc_bins=(str(root / "missing-nc"),), getent=bins[2], avahi_bins=(bins[5],), copy=bins[4],
            ), ["hwdata", "nc"])
            self.assertEqual(scan.tool_gaps(
                ping=bins[0], ip_bin=bins[1], arp=str(arp), oui=str(oui),
                nc_bins=(bins[3],), getent=str(root / "missing-getent"),
                avahi_bins=(str(root / "missing-avahi"),), copy=bins[4],
            ), ["names"])
            self.assertEqual(scan.tool_gaps(
                ping=bins[0], ip_bin=bins[1], arp=str(arp), oui=str(oui),
                nc_bins=(bins[3],), getent=bins[2], avahi_bins=(str(root / "missing-avahi"),), copy=bins[4],
            ), ["mdns"])
            self.assertEqual(scan.tool_gaps(
                ping=bins[0], ip_bin=str(root / "missing-ip"), arp=str(root / "missing-arp"),
                oui=str(oui), nc_bins=(bins[3],), getent=bins[2], avahi_bins=(bins[5],), copy=bins[4],
            ), ["ip"])


class HotkeyTests(unittest.TestCase):
    def setUp(self):
        self._saved_codes = scan._PANEL_KEYCODES
        scan._PANEL_KEYCODES = {57}

    def tearDown(self):
        scan._PANEL_KEYCODES = self._saved_codes

    def test_legacy_block_is_ours_and_the_loader_waits_for_parsed_binds(self):
        self.assertEqual(scan.classify_bindings(scan.HOTKEY_BLOCK), "ours")
        lua = scan.PANEL_BIND_LUA.decode("ascii")
        self.assertLess(lua.index("dofile(path)"), lua.index("o.bind("))
        self.assertEqual(lua.count("o.bind("), 1)
        self.assertIn('hl.on("config.reloaded"', lua)
        self.assertIn('panel = "io.github.07dcolem.mellow-ip-scan"', lua)
        self.assertIn("display_key", lua)
        self.assertIn("keycode", lua)
        self.assertIn('dispatcher.panel == "io.github.07dcolem.mellow-ip-scan"', lua)
        self.assertNotIn("opts.description", lua)
        self.assertNotIn("description ==", lua)
        self.assertNotIn("or 57", lua)
        self.assertNotIn("string.find", lua)
        self.assertNotIn("io.open", lua)
        self.assertNotIn("io.popen", lua)
        self.assertNotIn("hyprctl", lua)
        self.assertNotIn("toggleWindow", lua)
        self.assertNotIn("\x00", lua)
        qml = (ROOT / "Service.qml").read_text(encoding="utf-8")
        self.assertNotIn("hotkeyUpgradeStarted", qml)
        self.assertNotIn("upgrade", qml)
        self.assertNotIn("legacy_loader_upgrade", (ROOT / "bin" / "scan.py").read_text(encoding="utf-8"))

    def test_refuses_a_taken_or_edited_block(self):
        self.assertEqual(scan.classify_bindings('o.bind("SUPER + ALT + N", "Other", "true")\n'), "taken")
        self.assertEqual(scan.classify_bindings('o.bind("ALT + SUPER + N", "Other", "true")\n'), "taken")
        self.assertEqual(scan.classify_bindings('hl.bind("WIN + MOD1 + n", function() end)\n'), "taken")
        self.assertEqual(scan.classify_bindings("-- remember META+ALT+N\n"), "taken")
        self.assertEqual(scan.classify_bindings('o.bind("SUPER + SHIFT + ALT + N", "Other", "true")\n'), "free")
        self.assertEqual(scan.classify_bindings("-- remember SUPER + ALT + N\n"), "taken")
        self.assertEqual(scan.classify_bindings(scan.HOTKEY_BLOCK + scan.HOTKEY_BLOCK), "broken")
        mutated = scan.HOTKEY_BLOCK.replace("Mellow IP Scan", "Other")
        self.assertEqual(scan.classify_bindings(mutated), "broken")
        self.assertEqual(scan.classify_bindings("plain\n"), "free")

    def test_a_physical_keycode_for_n_is_taken_and_other_codes_are_not(self):
        self.assertEqual(scan.classify_bindings('o.bind("SUPER + ALT + code:57", "Personal", "true")\n'), "taken")
        self.assertEqual(scan.classify_bindings('o.bind("ALT + SUPER + code:57", "Personal", "true")\n'), "taken")
        self.assertEqual(scan.classify_bindings("-- SUPER + ALT + code:57\n"), "taken")
        self.assertEqual(scan.classify_bindings('o.bind("SUPER + ALT + code:34", "Webcam", "true")\n'), "free")
        self.assertEqual(scan.classify_bindings('o.bind("SUPER + ALT + code:10", "Workspace", "true")\n'), "free")
        self.assertEqual(scan.classify_bindings('o.bind("SUPER + SHIFT + ALT + code:57", "Other", "true")\n'), "free")
        self.assertEqual(scan.classify_bindings('o.bind("SUPER + ALT + code:0", "Zero", "true")\n'), "free")
        self.assertEqual(
            scan.classify_bindings(scan.HOTKEY_BLOCK + 'o.bind("SUPER + ALT + code:57", "Personal", "true")\n'),
            "taken",
        )
        self.assertEqual(
            scan.classify_bindings(scan.HOTKEY_BLOCK + 'o.bind("SUPER + ALT + code:34", "Webcam", "true")\n'),
            "ours",
        )
        scan._PANEL_KEYCODES = {0, 57}
        self.assertEqual(scan.classify_bindings('o.bind("SUPER + ALT + code:0", "Zero", "true")\n'), "free")
        scan._PANEL_KEYCODES = {46}
        self.assertEqual(scan.classify_bindings('o.bind("SUPER + ALT + code:46", "Dvorak", "true")\n'), "taken")
        self.assertEqual(scan.classify_bindings('o.bind("SUPER + ALT + code:57", "UsKey", "true")\n'), "free")

    def test_a_personal_live_chord_overrides_our_block(self):
        self.assertEqual(scan.combine_hotkey("free", True), "taken")
        self.assertEqual(scan.combine_hotkey("ours", True), "taken")
        self.assertEqual(scan.combine_hotkey("taken", False), "taken")
        self.assertEqual(scan.combine_hotkey("broken", True), "broken")
        self.assertEqual(scan.combine_hotkey("free", False), "free")
        self.assertEqual(scan.combine_hotkey("ours", False), "ours")
        self.assertTrue(scan.binds_include_panel_chord(
            json.dumps([{"key": "N", "modmask": scan.PANEL_CHORD_MASK, "submap": ""}])
        ))
        self.assertFalse(scan.binds_include_panel_chord(
            json.dumps([{"key": "N", "modmask": 68, "submap": "", "description": "Network"}])
        ))
        self.assertFalse(scan.binds_include_panel_chord(json.dumps([
            {"key": "N", "modmask": scan.PANEL_CHORD_MASK, "submap": "", "description": "Mellow IP Scan"},
        ])))
        self.assertTrue(scan.binds_include_panel_chord(json.dumps([
            {"key": "", "keycode": 57, "modmask": scan.PANEL_CHORD_MASK, "submap": ""},
        ])))
        self.assertFalse(scan.binds_include_panel_chord(json.dumps([
            {"key": "", "keycode": 0, "modmask": scan.PANEL_CHORD_MASK, "submap": "", "description": "Webcam"},
        ])))
        self.assertFalse(scan.binds_include_panel_chord(json.dumps([
            {"key": "", "keycode": 34, "modmask": scan.PANEL_CHORD_MASK, "submap": ""},
        ])))
        with self.assertRaises(scan.ScanError):
            scan.binds_include_panel_chord(b"not-json")

    def test_bind_text_sees_a_keycode_and_skips_our_keysym(self):
        personal = (
            "bind\n"
            "\tmodmask: 72\n"
            "\tsubmap: \n"
            "\tkey: SUPER + ALT + code:57\n"
            "\tkeycode: 0\n"
            "\tdescription: Personal\n"
            "\n"
        )
        webcam = (
            "bindd\n"
            "\tmodmask: 72\n"
            "\tsubmap: \n"
            "\tkey: SUPER + ALT + code:34\n"
            "\tkeycode: 0\n"
            "\tdescription: Make webcam overlay smaller\n"
            "\n"
        )
        ours = (
            "bind\n"
            "\tmodmask: 72\n"
            "\tsubmap: \n"
            "\tkey: SUPER + ALT + N\n"
            "\tkeycode: 0\n"
            "\tdescription: Mellow IP Scan\n"
            "\n"
        )
        mouse = (
            "bindm\n"
            "\tmodmask: 72\n"
            "\tsubmap: \n"
            "\tkey: N\n"
            "\tkeycode: 0\n"
            "\tdescription: Mouse\n"
            "\n"
        )
        wrong = personal.replace("modmask: 72", "modmask: 68", 1)
        field = (
            "bind\n"
            "\tmodmask: 72\n"
            "\tsubmap: \n"
            "\tkey: \n"
            "\tkeycode: 57\n"
            "\tdescription: Future\n"
            "\n"
        )
        self.assertTrue(scan.binds_text_include_panel_chord(personal.encode()))
        self.assertFalse(scan.binds_text_include_panel_chord(webcam.encode()))
        self.assertFalse(scan.binds_text_include_panel_chord(ours.encode()))
        self.assertFalse(scan.binds_text_include_panel_chord(mouse.encode()))
        self.assertFalse(scan.binds_text_include_panel_chord(wrong.encode()))
        self.assertTrue(scan.binds_text_include_panel_chord(field.encode()))
        self.assertTrue(scan.binds_text_include_panel_chord((ours + personal).encode()))
        self.assertEqual(scan._xkb_n_keycodes("us", ""), {57})
        self.assertEqual(scan._xkb_n_keycodes("us", "dvorak"), {46})
        self.assertEqual(scan._xkb_n_keycodes("us", "colemak"), {44})
        self.assertEqual(scan._xkb_n_keycodes("fr", ""), {57})
        self.assertNotIn(0, scan._xkb_n_keycodes("us", ""))
        self.assertEqual(scan._option_string(b"str: us\nset: true\n"), "us")
        self.assertEqual(scan._option_string(b"str: \nset: true\n"), "")

    def _bindings_home(self, tmp, text):
        home = Path(tmp)
        hypr = home / ".config" / "hypr"
        hypr.mkdir(parents=True)
        path = hypr / "bindings.lua"
        path.write_bytes(text)
        path.chmod(0o644)
        return home, path

    def test_publish_leaves_an_existing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = os.open(tmp, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                name = "bindings.lua"
                fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o644, dir_fd=directory)
                os.write(fd, b"-- current\n")
                os.close(fd)
                before = scan._identity_or_none(directory, name)
                self.assertFalse(scan.publish_absent(directory, name, scan.PANEL_BIND_LUA))
                blob, mode = scan.read_shared(directory, name, scan.MAX_BINDINGS)
                self.assertEqual(blob, b"-- current\n")
                self.assertEqual(mode, 0o644)
                self.assertEqual(scan._identity_or_none(directory, name), before)
                self.assertEqual(os.listdir(tmp), [name])
            finally:
                os.close(directory)

    def test_a_file_planted_at_rename_is_kept(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = os.open(tmp, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            real = scan._rename_noreplace

            def plant(dirfd, src, dst):
                fd = os.open(
                    dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                    0o644, dir_fd=dirfd,
                )
                os.write(fd, b"-- editor saved this\n")
                os.close(fd)
                return real(dirfd, src, dst)

            scan._rename_noreplace = plant
            try:
                self.assertFalse(scan.publish_absent(directory, "bindings.lua", scan.PANEL_BIND_LUA))
                blob, mode = scan.read_shared(directory, "bindings.lua", scan.MAX_BINDINGS)
                self.assertEqual(blob, b"-- editor saved this\n")
                self.assertEqual(mode, 0o644)
                self.assertEqual(os.listdir(tmp), ["bindings.lua"])
            finally:
                scan._rename_noreplace = real
                os.close(directory)

    def test_a_failed_write_creates_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = os.open(tmp, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            real = scan._fill_temp

            def partial_then_fail(handle, _data):
                os.write(handle, b"PARTIAL")
                raise scan.ScanError("short write")

            scan._fill_temp = partial_then_fail
            try:
                with self.assertRaises(scan.ScanError):
                    scan.publish_absent(directory, "bindings.lua", scan.PANEL_BIND_LUA)
                self.assertEqual(os.listdir(tmp), [])
            finally:
                scan._fill_temp = real
                os.close(directory)

    def test_a_symlink_at_the_loader_name_is_left(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = os.open(tmp, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                os.symlink("elsewhere", "bindings.lua", dir_fd=directory)
                self.assertFalse(scan.publish_absent(directory, "bindings.lua", scan.PANEL_BIND_LUA))
                self.assertTrue(stat.S_ISLNK(os.lstat(os.path.join(tmp, "bindings.lua")).st_mode))
                self.assertEqual(os.readlink(os.path.join(tmp, "bindings.lua")), "elsewhere")
                self.assertEqual(os.listdir(tmp), ["bindings.lua"])
            finally:
                os.close(directory)

    def test_shared_read_keeps_mode_and_refuses_a_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = os.open(tmp, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                name = "bindings.lua"
                fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o644, dir_fd=directory)
                os.write(fd, b"-- keep\n")
                os.close(fd)
                blob, mode = scan.read_shared(directory, name, scan.MAX_BINDINGS)
                self.assertEqual(blob, b"-- keep\n")
                self.assertEqual(mode, 0o644)
                os.chmod(os.path.join(tmp, name), 0o666)
                with self.assertRaises(scan.ScanError):
                    scan.read_shared(directory, name, scan.MAX_BINDINGS)
                os.unlink(name, dir_fd=directory)
                os.symlink("elsewhere", name, dir_fd=directory)
                with self.assertRaises(scan.ScanError):
                    scan.read_shared(directory, name, scan.MAX_BINDINGS)
            finally:
                os.close(directory)

    def _loader(self, home):
        return Path(home) / ".local" / "state" / "default" / "hypr" / "helpers.lua"

    def test_install_does_not_rename_user_bindings(self):
        with tempfile.TemporaryDirectory() as tmp:
            home, bindings = self._bindings_home(tmp, b"-- personal\n")
            before = bindings.stat().st_ino
            config = os.open(home / ".config" / "hypr", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            state_path = home / ".local" / "state" / "default" / "hypr"
            state_path.mkdir(parents=True)
            state = os.open(state_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            real_rename = os.rename
            renamed = []

            def record(*args, **kwargs):
                renamed.append(args)
                return real_rename(*args, **kwargs)

            os.rename = record
            try:
                got, wrote = scan.install_panel_bind(config, state, True)
                self.assertEqual((got, wrote), ("ours", True))
                self.assertEqual(renamed, [])
                self.assertEqual(bindings.read_bytes(), b"-- personal\n")
                self.assertEqual(bindings.stat().st_ino, before)
                self.assertEqual(bindings.stat().st_mode & 0o777, 0o644)
                loader = state_path / "helpers.lua"
                loader_inode = loader.stat().st_ino
                self.assertEqual(loader.read_bytes(), scan.PANEL_BIND_LUA)
                self.assertEqual(loader.stat().st_mode & 0o777, 0o600)
                again, wrote_again = scan.install_panel_bind(config, state, True)
                self.assertEqual((again, wrote_again), ("ours", False))
                self.assertEqual(loader.stat().st_ino, loader_inode)
                self.assertEqual(os.listdir(state_path), ["helpers.lua"])
            finally:
                os.rename = real_rename
                os.close(config)
                os.close(state)

    def test_a_save_during_the_hyprland_wait_is_kept(self):
        with tempfile.TemporaryDirectory() as tmp:
            home, bindings = self._bindings_home(tmp, b"-- personal\n")
            before = bindings.stat().st_ino
            saved = b'-- saved while hyprland was queried\no.bind("SUPER + ALT + N", "Other", "true")\n'

            def live():
                bindings.write_bytes(saved)
                return False

            real_live = scan.live_panel_chord
            real_hypr = scan._hyprctl
            scan.live_panel_chord = live
            scan._hyprctl = lambda args, timeout, limit: b""
            try:
                got, wrote = scan.panel_hotkey(str(home), True)
            finally:
                scan.live_panel_chord = real_live
                scan._hyprctl = real_hypr
            self.assertEqual((got, wrote), ("taken", False))
            self.assertEqual(bindings.read_bytes(), saved)
            self.assertEqual(bindings.stat().st_ino, before)
            self.assertFalse(self._loader(home).exists())

    def test_reload_errors_leave_the_new_file_and_the_user_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            home, bindings = self._bindings_home(tmp, b"-- personal\n")
            before = bindings.stat().st_ino
            seen = {"configerrors": 0}

            def hyprctl(args, timeout, limit):
                if args == ["configerrors"]:
                    seen["configerrors"] += 1
                    return b"clean\n" if seen["configerrors"] == 1 else b"new error\n"
                if args == ["reload"]:
                    return b""
                raise AssertionError(args)

            real_live = scan.live_panel_chord
            real_hypr = scan._hyprctl
            scan.live_panel_chord = lambda: False
            scan._hyprctl = hyprctl
            try:
                with self.assertRaises(scan.ScanError) as caught:
                    scan.panel_hotkey(str(home), True)
                self.assertIn("config errors", str(caught.exception))
            finally:
                scan.live_panel_chord = real_live
                scan._hyprctl = real_hypr
            self.assertEqual(bindings.read_bytes(), b"-- personal\n")
            self.assertEqual(bindings.stat().st_ino, before)
            loader = self._loader(home)
            self.assertEqual(loader.read_bytes(), scan.PANEL_BIND_LUA)

    def test_an_equivalent_chord_in_bindings_is_kept(self):
        with tempfile.TemporaryDirectory() as tmp:
            saved = b'o.bind("ALT + SUPER + N", "Personal", "true")\n'
            home, bindings = self._bindings_home(tmp, saved)
            before = bindings.stat().st_ino
            real_live = scan.live_panel_chord
            real_hypr = scan._hyprctl
            scan.live_panel_chord = lambda: False
            scan._hyprctl = lambda args, timeout, limit: b""
            try:
                got, wrote = scan.panel_hotkey(str(home), True)
            finally:
                scan.live_panel_chord = real_live
                scan._hyprctl = real_hypr
            self.assertEqual((got, wrote), ("taken", False))
            self.assertEqual(bindings.read_bytes(), saved)
            self.assertEqual(bindings.stat().st_ino, before)
            self.assertFalse(self._loader(home).exists())

    def test_setting_the_hotkey_reloads_and_leaves_user_bindings(self):
        with tempfile.TemporaryDirectory() as tmp:
            home, bindings = self._bindings_home(tmp, b"-- personal\n")
            before = bindings.stat().st_ino
            calls = []

            def hyprctl(args, timeout, limit):
                calls.append(list(args))
                return b""

            real_live = scan.live_panel_chord
            real_hypr = scan._hyprctl
            scan.live_panel_chord = lambda: False
            scan._hyprctl = hyprctl
            try:
                got, wrote = scan.panel_hotkey(str(home), True)
                self.assertEqual((got, wrote), ("ours", True))
                self.assertEqual(calls, [["configerrors"], ["reload"], ["configerrors"]])
                calls.clear()
                again, wrote_again = scan.panel_hotkey(str(home), False)
                self.assertEqual((again, wrote_again), ("ours", False))
                self.assertEqual(calls, [])
            finally:
                scan.live_panel_chord = real_live
                scan._hyprctl = real_hypr
            self.assertEqual(bindings.read_bytes(), b"-- personal\n")
            self.assertEqual(bindings.stat().st_ino, before)
            loader = self._loader(home)
            self.assertEqual(loader.read_bytes(), scan.PANEL_BIND_LUA)
            self.assertEqual(stat.S_IMODE(loader.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(loader.parent.stat().st_mode), 0o700)

    def test_an_existing_state_module_is_not_replaced(self):
        with tempfile.TemporaryDirectory() as tmp:
            home, bindings = self._bindings_home(tmp, b"-- personal\n")
            state_path = home / ".local" / "state" / "default" / "hypr"
            state_path.mkdir(parents=True)
            foreign = state_path / "helpers.lua"
            foreign.write_bytes(b"-- user module\n")
            foreign.chmod(0o644)
            before = foreign.stat().st_ino
            config = os.open(home / ".config" / "hypr", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            state = os.open(state_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                got, wrote = scan.install_panel_bind(config, state, True)
                self.assertEqual((got, wrote), ("broken", False))
                self.assertEqual(foreign.read_bytes(), b"-- user module\n")
                self.assertEqual(foreign.stat().st_ino, before)
                self.assertEqual(bindings.read_bytes(), b"-- personal\n")
            finally:
                os.close(config)
                os.close(state)

    def _quiet_hypr(self, live):
        real_live = scan.live_panel_chord
        real_hypr = scan._hyprctl
        scan.live_panel_chord = live
        scan._hyprctl = lambda args, timeout, limit: b""
        return real_live, real_hypr

    def test_legacy_block_publishes_the_loader_without_writing_bindings(self):
        with tempfile.TemporaryDirectory() as tmp:
            saved = scan.HOTKEY_BLOCK.encode("utf-8")
            home, bindings = self._bindings_home(tmp, saved)
            before = bindings.stat().st_ino
            real_live, real_hypr = self._quiet_hypr(lambda: False)
            real_rename = os.rename
            renamed = []

            def record(*args, **kwargs):
                renamed.append(args)
                return real_rename(*args, **kwargs)

            os.rename = record
            try:
                quiet, wrote_quiet = scan.panel_hotkey(str(home), False)
                self.assertEqual((quiet, wrote_quiet), ("ours", False))
                self.assertFalse(self._loader(home).exists())
                got, wrote = scan.panel_hotkey(str(home), True)
                self.assertEqual((got, wrote), ("ours", True))
                loader = self._loader(home)
                loader_inode = loader.stat().st_ino
                again, wrote_again = scan.panel_hotkey(str(home), True)
                self.assertEqual((again, wrote_again), ("ours", False))
                self.assertEqual(loader.stat().st_ino, loader_inode)
            finally:
                os.rename = real_rename
                scan.live_panel_chord = real_live
                scan._hyprctl = real_hypr
            self.assertEqual(renamed, [])
            self.assertEqual(bindings.read_bytes(), saved)
            self.assertEqual(bindings.stat().st_ino, before)
            self.assertEqual(self._loader(home).read_bytes(), scan.PANEL_BIND_LUA)

    def test_legacy_block_plus_a_keycode_publishes_and_stays_taken(self):
        with tempfile.TemporaryDirectory() as tmp:
            saved = scan.HOTKEY_BLOCK + 'o.bind("SUPER + ALT + code:57", "Personal", "true")\n'
            home, bindings = self._bindings_home(tmp, saved.encode("utf-8"))
            before = bindings.stat().st_ino
            real_live, real_hypr = self._quiet_hypr(lambda: False)
            try:
                got, wrote = scan.panel_hotkey(str(home), True)
            finally:
                scan.live_panel_chord = real_live
                scan._hyprctl = real_hypr
            self.assertEqual((got, wrote), ("taken", True))
            self.assertEqual(bindings.read_bytes(), saved.encode("utf-8"))
            self.assertEqual(bindings.stat().st_ino, before)
            self.assertEqual(self._loader(home).read_bytes(), scan.PANEL_BIND_LUA)

    def test_a_live_keycode_overrides_the_legacy_block_and_still_publishes(self):
        with tempfile.TemporaryDirectory() as tmp:
            saved = scan.HOTKEY_BLOCK.encode("utf-8")
            home, bindings = self._bindings_home(tmp, saved)
            before = bindings.stat().st_ino
            real_live, real_hypr = self._quiet_hypr(lambda: True)
            try:
                got, wrote = scan.panel_hotkey(str(home), True)
            finally:
                scan.live_panel_chord = real_live
                scan._hyprctl = real_hypr
            self.assertEqual((got, wrote), ("taken", True))
            self.assertEqual(bindings.read_bytes(), saved)
            self.assertEqual(bindings.stat().st_ino, before)
            self.assertEqual(self._loader(home).read_bytes(), scan.PANEL_BIND_LUA)

    def test_a_foreign_loader_is_not_replaced_when_the_legacy_block_is_present(self):
        with tempfile.TemporaryDirectory() as tmp:
            saved = scan.HOTKEY_BLOCK.encode("utf-8")
            home, bindings = self._bindings_home(tmp, saved)
            foreign = self._loader(home)
            foreign.parent.mkdir(parents=True)
            foreign.write_bytes(b"-- user module\n")
            foreign.chmod(0o644)
            before = foreign.stat().st_ino
            real_live, real_hypr = self._quiet_hypr(lambda: False)
            try:
                got, wrote = scan.panel_hotkey(str(home), True)
            finally:
                scan.live_panel_chord = real_live
                scan._hyprctl = real_hypr
            self.assertEqual((got, wrote), ("broken", False))
            self.assertEqual(foreign.read_bytes(), b"-- user module\n")
            self.assertEqual(foreign.stat().st_ino, before)
            self.assertEqual(bindings.read_bytes(), saved)

    def _lua_binary(self):
        for candidate in ("/usr/bin/lua5.4", "/usr/bin/lua"):
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return candidate
        return None

    def _run_loader(self, scenario, layout="us", variant="", keys="", keyboard="ok"):
        lua = self._lua_binary()
        if lua is None:
            self.skipTest("lua is not installed")
        script = r"""
            package.path = (os.getenv("MELLOW_FAKE") or "") .. "/?.lua;" .. package.path
            local scenario = os.getenv("MELLOW_CASE")
            local registered = {}
            local handlers = {}
            local timers = {}
            local MODS = {
              SHIFT = 1, CAPS = 2, CTRL = 4, CONTROL = 4, ALT = 8, MOD1 = 8,
              MOD2 = 16, MOD3 = 32, SUPER = 64, WIN = 64, LOGO = 64, MOD4 = 64,
              META = 64, MOD5 = 128,
            }
            local function parse(keys)
              local mask, key = 0, nil
              for part in string.gmatch(keys, "[^+]+") do
                local token = string.upper((string.gsub(part, "^%s*(.-)%s*$", "%1")))
                local bit = MODS[token]
                if bit then mask = mask + bit else key = token end
              end
              return key, mask
            end
            hl = {
              dsp = { exec_cmd = function(cmd) return { cmd = cmd } end },
              on = function(name, fn)
                handlers[name] = handlers[name] or {}
                handlers[name][#handlers[name] + 1] = fn
              end,
              timer = function(fn, opts)
                timers[#timers + 1] = fn
              end,
            }
            function hl.bind(keys, dispatcher, opts)
              local key, mask = parse(keys)
              local row = {
                key = key, modmask = mask, description = opts and opts.description,
                dispatcher = dispatcher, submap = "", mouse = false,
                display_key = keys, keycode = 0,
              }
              -- Hyprland stores code:N as an empty key and keycode 0. The
              -- display string is the only place the code survives.
              if string.match(key or "", "^CODE:%d+$") then
                row.key = ""
                row.keycode = 0
                row.display_key = keys
              end
              if scenario == "keycode-field" then
                row.key = ""
                row.display_key = ""
                row.keycode = 57
              end
              registered[#registered + 1] = row
              return row
            end
            dofile(os.getenv("MELLOW_LOADER"))
            local function finish()
              local list = handlers["config.reloaded"] or {}
              for index = 1, #list do list[index]() end
              local queued = timers
              timers = {}
              for index = 1, #queued do queued[index]() end
            end
            if scenario == "equivalent" then
              o.bind("ALT + SUPER + N", "Personal", "true")
            elseif scenario == "other-file" then
              o.bind("WIN + MOD1 + n", "From input.lua", "true")
            elseif scenario == "later-handler" then
              hl.on("config.reloaded", function()
                o.bind("META + ALT + N", "After reload", "true")
              end)
            elseif scenario == "old-loader" then
              o.bind("SUPER + ALT + N", "Mellow IP Scan", { panel = "io.github.07dcolem.mellow-ip-scan" })
              o.bind("ALT + SUPER + N", "Personal", "true")
            elseif scenario == "listed-only" then
              o.bind("SUPER + ALT + N", "Mellow IP Scan", { panel = "io.github.07dcolem.mellow-ip-scan" })
            elseif scenario == "listed-code" then
              o.bind("SUPER + ALT + N", "Mellow IP Scan", { panel = "io.github.07dcolem.mellow-ip-scan" })
              o.bind("SUPER + ALT + code:57", "Personal", "true")
            elseif scenario == "later-code" then
              hl.on("config.reloaded", function()
                o.bind("SUPER + ALT + code:57", "After reload", "true")
              end)
            elseif scenario == "keycode-field" then
              o.bind("SUPER + ALT + code:57", "Personal", "true")
            elseif scenario == "free" then
              o.bind("SUPER + ALT + M", "Something else", "true")
            elseif scenario == "desc-key" then
              o.bind("SUPER + ALT + N", "Mellow IP Scan", "true")
            elseif scenario == "desc-other" then
              o.bind("SUPER + ALT + M", "Mellow IP Scan", "true")
            elseif scenario == "bind" then
              o.bind(os.getenv("MELLOW_BIND"), "Personal", "true")
            else
              error("unknown case")
            end
            finish()
            local mellow, personal = 0, 0
            for index = 1, #registered do
              local row = registered[index]
              local cmd = ""
              if type(row.dispatcher) == "table" and type(row.dispatcher.cmd) == "string" then
                cmd = row.dispatcher.cmd
              end
              if string.sub(cmd, 1, 6) == "panel:" then
                mellow = mellow + 1
              else
                personal = personal + 1
              end
            end
            io.write(string.format("mellow=%d personal=%d\n", mellow, personal))
        """
        with tempfile.TemporaryDirectory() as tmp:
            loader = Path(tmp) / "helpers.lua"
            loader.write_bytes(scan.PANEL_BIND_LUA)
            hypr = Path(tmp) / "default" / "hypr"
            hypr.mkdir(parents=True)
            (hypr / "helpers.lua").write_text(
                "o = o or {}\n"
                "function o.bind(keys, description, dispatcher, options)\n"
                "  local opts = options or {}\n"
                "  if description then opts.description = description end\n"
                "  if type(dispatcher) == \"table\" and type(dispatcher.panel) == \"string\" then\n"
                "    dispatcher = \"panel:\" .. dispatcher.panel\n"
                "  end\n"
                "  if type(dispatcher) == \"string\" then dispatcher = { cmd = dispatcher } end\n"
                "  return hl.bind(keys, dispatcher, opts)\n"
                "end\n",
                encoding="utf-8",
            )
            if keyboard == "ok":
                (hypr / "keyboard.lua").write_text(
                    "local keyboard = {}\n"
                    "function keyboard.selected()\n"
                    "  return {\n"
                    "    XKBLAYOUT = os.getenv(\"MELLOW_LAYOUT\") or \"us\",\n"
                    "    XKBVARIANT = os.getenv(\"MELLOW_VARIANT\") or \"\",\n"
                    "  }\n"
                    "end\n"
                    "return keyboard\n",
                    encoding="utf-8",
                )
            elif keyboard == "error":
                (hypr / "keyboard.lua").write_text(
                    "local keyboard = {}\n"
                    "function keyboard.selected()\n"
                    "  error(\"unavailable\")\n"
                    "end\n"
                    "return keyboard\n",
                    encoding="utf-8",
                )
            elif keyboard == "empty":
                (hypr / "keyboard.lua").write_text(
                    "local keyboard = {}\n"
                    "function keyboard.selected()\n"
                    "  return {}\n"
                    "end\n"
                    "return keyboard\n",
                    encoding="utf-8",
                )
            elif keyboard != "missing":
                raise AssertionError(keyboard)
            env = os.environ.copy()
            env["MELLOW_CASE"] = scenario
            env["MELLOW_LOADER"] = str(loader)
            env["MELLOW_FAKE"] = tmp
            env["MELLOW_LAYOUT"] = layout
            env["MELLOW_VARIANT"] = variant
            env["MELLOW_BIND"] = keys
            env["OMARCHY_PATH"] = tmp
            result = subprocess.run(
                [lua, "-"], input=textwrap.dedent(script).encode("utf-8"),
                capture_output=True, env=env, timeout=10, check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))
        return result.stdout.decode("utf-8", "replace").strip()

    def test_equivalent_or_later_bind_takes_the_chord(self):
        self.assertEqual(self._run_loader("equivalent"), "mellow=0 personal=1")
        self.assertEqual(self._run_loader("other-file"), "mellow=0 personal=1")
        self.assertEqual(self._run_loader("later-handler"), "mellow=0 personal=1")
        self.assertEqual(self._run_loader("old-loader"), "mellow=0 personal=1")
        self.assertEqual(self._run_loader("free"), "mellow=1 personal=1")
        self.assertEqual(self._run_loader("listed-only"), "mellow=1 personal=0")
        self.assertEqual(self._run_loader("listed-code"), "mellow=0 personal=1")
        self.assertEqual(self._run_loader("later-code"), "mellow=0 personal=1")
        self.assertEqual(self._run_loader("keycode-field"), "mellow=0 personal=1")

    def test_a_keycode_bind_follows_the_layout_table(self):
        self.assertEqual(self._run_loader("bind", keys="SUPER + ALT + code:57"), "mellow=0 personal=1")
        self.assertEqual(self._run_loader("bind", keys="ALT + SUPER + code:57"), "mellow=0 personal=1")
        self.assertEqual(self._run_loader("bind", keys="SUPER + ALT + code:34"), "mellow=1 personal=1")
        self.assertEqual(self._run_loader("bind", keys="SHIFT + SUPER + ALT + code:57"), "mellow=1 personal=1")
        self.assertEqual(self._run_loader("bind", "us", "dvorak", "SUPER + ALT + code:46"), "mellow=0 personal=1")
        self.assertEqual(self._run_loader("bind", "us", "dvorak", "SUPER + ALT + code:57"), "mellow=1 personal=1")
        self.assertEqual(self._run_loader("bind", "us", "colemak", "SUPER + ALT + code:44"), "mellow=0 personal=1")
        self.assertEqual(self._run_loader("bind", "us", "workman", "SUPER + ALT + code:44"), "mellow=0 personal=1")
        self.assertEqual(self._run_loader("bind", "us", "workman", "SUPER + ALT + code:57"), "mellow=1 personal=1")
        self.assertEqual(self._run_loader("bind", "us", "dvorak-intl", "SUPER + ALT + code:46"), "mellow=0 personal=1")
        self.assertEqual(self._run_loader("bind", "fr", "", "SUPER + ALT + code:57"), "mellow=0 personal=1")
        self.assertEqual(self._run_loader("bind", "fr", "", "SUPER + ALT + code:34"), "mellow=1 personal=1")
        self.assertEqual(self._run_loader("bind", "de", "", "SUPER + ALT + code:57"), "mellow=0 personal=1")
        self.assertEqual(self._run_loader("bind", "gb", "", "SUPER + ALT + code:34"), "mellow=1 personal=1")
        self.assertEqual(self._run_loader("bind", "ru", "dvorak", "SUPER + ALT + code:57"), "mellow=0 personal=1")
        self.assertEqual(self._run_loader("bind", "ru", "dvorak", "SUPER + ALT + code:46"), "mellow=1 personal=1")
        self.assertEqual(self._run_loader("bind", "ru,us", ",dvorak", "SUPER + ALT + code:46"), "mellow=0 personal=1")
        self.assertEqual(self._run_loader("bind", "ru,us", ",dvorak", "SUPER + ALT + code:57"), "mellow=1 personal=1")

    def test_an_unlisted_layout_does_not_guess_a_keycode(self):
        # Any code bind counts when the layout is not in the table, including
        # webcam codes. A keysym chord is still added when no code bind exists.
        for layout, variant in (("jp", ""), ("us", "intl"), ("us", "rus"), ("us", "chr"), ("de", "neo"), ("fr", "dvorak")):
            self.assertEqual(
                self._run_loader("bind", layout, variant, "SUPER + ALT + code:57"),
                "mellow=0 personal=1",
            )
            self.assertEqual(
                self._run_loader("bind", layout, variant, "SUPER + ALT + code:34"),
                "mellow=0 personal=1",
            )
            self.assertEqual(self._run_loader("free", layout, variant), "mellow=1 personal=1")
        self.assertEqual(
            self._run_loader("bind", keys="SUPER + ALT + code:34", keyboard="missing"),
            "mellow=0 personal=1",
        )
        self.assertEqual(self._run_loader("free", keyboard="missing"), "mellow=1 personal=1")
        self.assertEqual(
            self._run_loader("bind", keys="SUPER + ALT + code:34", keyboard="error"),
            "mellow=0 personal=1",
        )
        self.assertEqual(
            self._run_loader("bind", keys="SUPER + ALT + code:57", keyboard="empty"),
            "mellow=0 personal=1",
        )
        self.assertEqual(self._run_loader("free", keyboard="empty"), "mellow=1 personal=1")

    def test_a_personal_bind_is_not_swallowed_for_its_description(self):
        self.assertEqual(self._run_loader("desc-key"), "mellow=0 personal=1")
        self.assertEqual(self._run_loader("desc-other"), "mellow=1 personal=1")


class CancelTests(unittest.TestCase):
    def tearDown(self):
        scan._CANCELLED = False
        scan._CANCEL.clear()
        scan._STOP_EVENT = None
        scan._reap_tracked()
        scan._LIVE.clear()
        signal.pthread_sigmask(signal.SIG_UNBLOCK, scan._CANCEL_SIGNALS)

    def test_cancel_reaps_a_child_that_ignores_sigterm(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = write_script(Path(tmp), "linger", """\
                #!/usr/bin/python3 -I
                import signal, sys, time
                signal.signal(signal.SIGTERM, signal.SIG_IGN)
                sys.stdout.write("ready\\n")
                sys.stdout.flush()
                time.sleep(30)
            """)
            scan._CANCEL.clear()
            proc = scan._spawn([script], {"PATH": "/usr/bin", "LC_ALL": "C"}, subprocess.DEVNULL)
            try:
                ready, _, _ = select.select([proc.stdout], [], [], 2)
                self.assertTrue(ready)
                self.assertEqual(os.read(proc.stdout.fileno(), 16), b"ready\n")
                self.assertIsNone(proc.poll())
                started = time.monotonic()
                scan._on_stop(signal.SIGTERM, None)
                self.assertLess(time.monotonic() - started, 0.05)
                deadline = time.monotonic() + 2
                while proc.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertLess(time.monotonic() - started, 2)
                self.assertIsNotNone(proc.poll())
                with self.assertRaises(ProcessLookupError):
                    os.kill(proc.pid, 0)
            finally:
                scan._untrack(proc)
                for stream in (proc.stdout, proc.stderr):
                    if stream is not None:
                        stream.close()

    def test_run_capped_stops_when_cancelled(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = write_script(Path(tmp), "linger", """\
                #!/usr/bin/python3 -I
                import signal, sys, time
                signal.signal(signal.SIGTERM, signal.SIG_IGN)
                sys.stdout.write("ready\\n")
                sys.stdout.flush()
                time.sleep(30)
            """)
            scan._CANCEL.clear()
            holder = {}

            def run():
                holder["result"] = scan.run_capped([script], 10, 1024)

            worker = threading.Thread(target=run)
            worker.start()
            deadline = time.monotonic() + 2
            while not scan._LIVE and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(scan._LIVE)
            started = time.monotonic()
            scan._on_stop(signal.SIGTERM, None)
            worker.join(2)
            self.assertFalse(worker.is_alive())
            self.assertLess(time.monotonic() - started, 2)
            code, _out, _err = holder["result"]
            self.assertEqual(code, 124)
            self.assertEqual(scan._LIVE, [])
            scan._CANCELLED = False
            scan._CANCEL.clear()
            code, _out, _err = scan.run_capped(["/usr/bin/true"], 2, 64)
            self.assertEqual(code, 0)

    def test_stop_handler_does_not_take_the_live_lock(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = write_script(Path(tmp), "linger", """\
                #!/usr/bin/python3 -I
                import signal, sys, time
                signal.signal(signal.SIGTERM, signal.SIG_IGN)
                sys.stdout.write("ready\\n")
                sys.stdout.flush()
                time.sleep(30)
            """)
            scan._CANCELLED = False
            scan._CANCEL.clear()
            proc = scan._spawn([script], {"PATH": "/usr/bin", "LC_ALL": "C"}, subprocess.DEVNULL)
            try:
                ready, _, _ = select.select([proc.stdout], [], [], 2)
                self.assertTrue(ready)
                self.assertEqual(os.read(proc.stdout.fileno(), 16), b"ready\n")
                box = {}

                def call():
                    started = time.monotonic()
                    scan._on_stop(signal.SIGTERM, None)
                    box["dt"] = time.monotonic() - started

                scan._LIVE_LOCK.acquire()
                try:
                    worker = threading.Thread(target=call)
                    worker.start()
                    worker.join(0.2)
                    self.assertFalse(worker.is_alive())
                    self.assertLess(box["dt"], 0.1)
                    time.sleep(0.05)
                    self.assertIsNone(proc.poll())
                finally:
                    scan._LIVE_LOCK.release()
                deadline = time.monotonic() + 2
                while proc.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertIsNotNone(proc.poll())
                with self.assertRaises(ProcessLookupError):
                    os.kill(proc.pid, 0)
            finally:
                scan._untrack(proc)
                for stream in (proc.stdout, proc.stderr):
                    if stream is not None:
                        stream.close()


if __name__ == "__main__":
    unittest.main()

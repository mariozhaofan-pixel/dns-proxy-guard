"""Synthetic installation metadata only. No real registry or filesystem probes."""

from contextlib import nullcontext
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
try:
    from browser_inventory import inventory, REPOSITORY
finally:
    sys.path.pop(0)


class Registry:
    KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY = 1, 2, 4
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE = "user", "machine"
    REG_EXPAND_SZ = 2

    def __init__(self, entries=None):
        self.entries = entries or {}

    def OpenKey(self, root, key, _, flags):
        data = self.entries.get((root, key, flags))
        if data is None:
            raise FileNotFoundError()
        if data is False:
            raise PermissionError("PRIVATE registry")
        return nullcontext(data)

    def QueryValueEx(self, data, name):
        return data[name], 1

    def QueryInfoKey(self, data):
        return (len(data),)

    def EnumKey(self, data, index):
        return data[index]


def files(*paths):
    def probe(path):
        if path.startswith("\\\\"):
            raise AssertionError("UNC path")
        if "blocked" in path:
            raise PermissionError("PRIVATE")
        if path not in paths:
            raise FileNotFoundError()
        return SimpleNamespace(st_mode=0o100755)
    return probe


class BrowserInventoryTests(unittest.TestCase):
    def test_windows_dedup_stale_and_private(self):
        menu = r"Software\Clients\StartMenuInternet"
        apps = r"Software\Microsoft\Windows\CurrentVersion\App Paths"
        path = r"C:\PRIVATE Name\Quark\quark.exe"
        reg = Registry({
            ("user", menu, 5): ["PRIVATE"],
            ("user", menu + r"\PRIVATE\shell\open\command", 5): {None: path + " --PRIVATE"},
            ("machine", apps + r"\quark.exe", 3): {None: '"' + path + '"'},
            ("machine", apps + r"\chrome.exe", 3): {None: r"C:\missing\chrome.exe"},
            ("machine", apps + r"\firefox.exe", 3): {None: r"\\PRIVATE\d\firefox.exe"},
        })
        data = inventory("Windows", {"LOCALAPPDATA": r"C:\PRIVATE Name"}, files(path), reg,
                         drive_check=lambda drive: drive == "C:")
        self.assertEqual(data["browsers"], [dict(name="Quark", status="untested",
                         methods=["App Paths", "StartMenuInternet", "standard location"])])
        self.assertNotIn("PRIVATE", json.dumps(data))
        self.assertTrue(data["access_limited"])

    def test_no_probe_on_untrusted_roots(self):
        def reject_probe(path):
            self.fail("Unexpected file access")

        apps = r"Software\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe"
        for root in (r"\\PRIVATE\share", "//PRIVATE/share", r"\\?\C:\PRIVATE",
                     r"Z:\PRIVATE", r"C:PRIVATE", "relative"):
            with self.subTest(root=root):
                reg = Registry({("user", apps, 5): {None: root + r"\chrome.exe"}})
                data = inventory("Windows", {"LOCALAPPDATA": root, "ProgramFiles": root},
                                 reject_probe, reg, drive_check=lambda drive: drive == "C:")
                self.assertTrue(data["access_limited"])
                self.assertFalse(data["embedded_hosts"])
                self.assertFalse(data["browsers"])
                self.assertNotIn("PRIVATE", json.dumps(data))

    def test_msix_and_desktop_without_cli(self):
        reg = Registry({
            ("user", REPOSITORY, 1): ["OpenAI.Codex_1", "Claude_1"],
            ("user", REPOSITORY + r"\OpenAI.Codex_1", 1): {"PackageRootFolder": r"C:\PRIVATE"},
            ("user", REPOSITORY + r"\Claude_1", 1): {"PackageRootFolder": r"C:\missing"},
        })
        env = {"ProgramFiles": r"C:\PRIVATE"}
        cli = r"C:\PRIVATE\Claude\Claude.exe"
        probe = files(cli, r"C:\PRIVATE\app\ChatGPT.exe")
        data = inventory("Windows", env, probe, reg, drive_check=lambda drive: drive == "C:")
        self.assertEqual(data["browsers"], [])
        self.assertEqual(data["embedded_hosts"], [dict(name="Codex Desktop", methods=["MSIX"],
                         status="untested", embedded_browser="unknown")])
        probe = files(cli, r"C:\PRIVATE\Claude\resources\app.asar")
        data = inventory("Windows", env, probe, Registry(), drive_check=lambda drive: drive == "C:")
        self.assertEqual(data["embedded_hosts"][0]["name"], "Claude Desktop")
        self.assertNotIn("PRIVATE", json.dumps(data))

    def test_macos(self):
        probe = files("/System/Applications/Safari.app/Contents/MacOS/Safari",
                      "/Applications/Safari.app/Contents/MacOS/Safari",
                      "/Users/PRIVATE/Applications/夸克.app/Contents/MacOS/Quark",
                      "/Applications/Codex.app/Contents/MacOS/Codex",
                      "/Applications/Claude.app/Contents/MacOS/Claude")
        data = inventory("Darwin", {"HOME": "/Users/PRIVATE"}, probe)
        self.assertEqual([row["name"] for row in data["browsers"]], ["Quark", "Safari"])
        self.assertEqual([row["name"] for row in data["embedded_hosts"]],
                         ["Claude Desktop", "Codex Desktop"])
        self.assertNotIn("PRIVATE", json.dumps(data))

    def test_linux(self):
        data = inventory("Linux", {}, files("/usr/bin/firefox", "/snap/bin/chromium",
                                            "/usr/bin/brave-browser", "/usr/bin/codex"))
        self.assertEqual([row["name"] for row in data["browsers"]], ["Brave", "Chromium", "Firefox"])
        self.assertFalse(data["embedded_hosts"])

    def test_denied_and_missing(self):
        reg = Registry({("user", REPOSITORY, 1): False})
        for data in (inventory("Windows", {}, files(), reg),
                     inventory("Linux", {"HOME": "/blocked"}, files())):
            self.assertTrue(data["access_limited"])
            self.assertNotIn("PRIVATE", json.dumps(data))
            self.assertFalse(data["browsers"])
        self.assertFalse(inventory("Darwin", {}, files())["browsers"])


if __name__ == "__main__":
    unittest.main()

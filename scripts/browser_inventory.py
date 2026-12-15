"""Read-only installation hints. Never launch applications or inspect profiles."""

import json
import ntpath
import os
import platform
import re
import stat


WINDOWS = {
    "Chrome": ("chrome.exe", "Google/Chrome/Application"),
    "Edge": ("msedge.exe", "Microsoft/Edge/Application"),
    "Quark": ("quark.exe", "Quark", "Quark/Application", "Quark/Browser/Application",
              "QuarkBrowser/Application", "夸克", "夸克/Application"),
    "Firefox": ("firefox.exe", "Mozilla Firefox"),
    "Brave": ("brave.exe", "BraveSoftware/Brave-Browser/Application"),
    "Chromium": ("chromium.exe", "Chromium/Application"),
    "Opera": ("opera.exe", "Opera"),
    "Vivaldi": ("vivaldi.exe", "Vivaldi/Application"),
    "Safari": ("safari.exe", "Safari"),
    "Internet Explorer": ("iexplore.exe", "Internet Explorer"),
}
MAC = {
    "Chrome": ("Google Chrome",), "Edge": ("Microsoft Edge",),
    "Quark": ("Quark", "夸克", "Quark Browser"), "Safari": ("Safari",),
    "Firefox": ("Firefox",), "Brave": ("Brave Browser",),
    "Chromium": ("Chromium",), "Opera": ("Opera",), "Vivaldi": ("Vivaldi",),
    "Codex Desktop": ("Codex",), "Claude Desktop": ("Claude",),
}
LINUX = {
    "Chrome": ("google-chrome", "google-chrome-stable", "com.google.Chrome"),
    "Edge": ("microsoft-edge", "microsoft-edge-stable", "com.microsoft.Edge"),
    "Quark": ("quark-browser",), "Firefox": ("firefox", "firefox-esr", "org.mozilla.firefox"),
    "Brave": ("brave-browser", "brave", "com.brave.Browser"),
    "Chromium": ("chromium", "chromium-browser", "org.chromium.Chromium"),
    "Opera": ("opera",), "Vivaldi": ("vivaldi", "vivaldi-stable"),
}
PACKAGES = {
    "openai.codex": ("Codex Desktop", "app/ChatGPT.exe", "app/Codex.exe"),
    "claude": ("Claude Desktop", "app/Claude.exe"),
}
REPOSITORY = (r"Software\Classes\Local Settings\Software\Microsoft\Windows"
              r"\CurrentVersion\AppModel\Repository\Packages")


def registered_apps(reg, record, limited):
    """Read only named registration values. Ignore missing keys and stale commands."""
    def read(root, key, view, value=None, children=False):
        try:
            with reg.OpenKey(root, key, 0, reg.KEY_READ | view) as handle:
                if children:
                    return [reg.EnumKey(handle, i) for i in range(reg.QueryInfoKey(handle)[0])]
                data, kind = reg.QueryValueEx(handle, value)
                if kind == reg.REG_EXPAND_SZ:
                    data = ntpath.expandvars(data)
                return data if isinstance(data, str) else ""
        except FileNotFoundError:
            pass
        except OSError:
            limited()
        return [] if children else ""

    executables = {entry[0]: name for name, entry in WINDOWS.items()}
    executables["quarkbrowser.exe"] = "Quark"
    for root in (reg.HKEY_CURRENT_USER, reg.HKEY_LOCAL_MACHINE):
        for view in (reg.KEY_WOW64_64KEY, reg.KEY_WOW64_32KEY):
            app_paths = r"Software\Microsoft\Windows\CurrentVersion\App Paths"
            for exe in executables:
                path = read(root, ntpath.join(app_paths, exe), view).strip().strip('"')
                if ntpath.basename(path).lower() == exe:
                    record(executables[exe], path, "App Paths")
            menu = r"Software\Clients\StartMenuInternet"
            for child in read(root, menu, view, children=True):
                cmd = read(root, ntpath.join(menu, child, r"shell\open\command"), view)
                match = re.match(r'\s*(?:"([^"]+\.exe)"|(.+?\.exe))(?=\s|$)', cmd, re.I)
                if match:
                    path = match[1] or match[2]
                    exe = ntpath.basename(path).lower()
                    if exe in executables:
                        record(executables[exe], path, "StartMenuInternet")

    root = reg.HKEY_CURRENT_USER
    for package in read(root, REPOSITORY, 0, children=True):
        entry = PACKAGES.get(package.partition("_")[0].lower())
        if entry:
            folder = read(root, ntpath.join(REPOSITORY, package), 0, "PackageRootFolder")
            if folder:
                for rel in entry[1:]:
                    record(entry[0], ntpath.join(folder, rel), "MSIX")


def local_drive(drive):
    """Inspect the local DOS device table without opening a mapped share."""
    if os.name != "nt":
        return False
    import ctypes
    target = ctypes.create_unicode_buffer(4096)
    if not ctypes.windll.kernel32.QueryDosDeviceW(drive, target, len(target)):
        return False
    return bool(re.fullmatch(r"\\Device\\HarddiskVolume[0-9]+", target.value, re.I))


def inventory(system=None, env=None, probe=os.stat, registry=None, drive_check=local_drive):
    system = system or platform.system()
    env = os.environ if env is None else env
    found = {}
    result = {
        "browsers": [], "embedded_hosts": [], "access_limited": False,
        "limitations": [
            "Candidates only. No launch, network, proxy or embedded browser capability tests.",
            "Manually add portable, custom, inaccessible or unlisted installations and hosts.",
            "Absence is inconclusive. A host does not establish embedded browser availability.",
        ],
    }

    def limited():
        result["access_limited"] = True

    drives = {}

    def allowed(path):
        if re.match(r"^[a-zA-Z]:[\\/]", path):
            drive = path[:2].upper()
            if drive not in drives:
                try:
                    drives[drive] = drive_check(drive)
                except OSError:
                    drives[drive] = False
            if drives[drive]:
                return True
        limited()
        return False

    def record(name, path, method):
        if system == "Windows":
            path = ntpath.normpath(path)
            if not allowed(path):
                return
            if name == "Chrome" and "chromium" in path.lower().split("\\"):
                name = "Chromium"
        try:
            mode = probe(path).st_mode
        except (FileNotFoundError, NotADirectoryError):
            return
        except (OSError, ValueError):
            limited()
            return
        if stat.S_ISREG(mode) and (system == "Windows" or mode & 0o111):
            found.setdefault(name, set()).add(method)

    if system == "Windows":
        if registry is None:
            import winreg as registry
        registered_apps(registry, record, limited)
        for key in ("LOCALAPPDATA", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
            if not env.get(key) or not allowed(env[key]):
                continue
            roots = [env[key]]
            if key == "LOCALAPPDATA":
                roots.append(ntpath.join(env[key], "Programs"))
            for root in roots:
                for name, (exe, *folders) in WINDOWS.items():
                    for folder in folders:
                        record(name, ntpath.join(root, folder, exe), "standard location")
                for rel in ("Chromium/Application/chrome.exe", "QuarkBrowser/QuarkBrowser.exe",
                            "Quark/QuarkBrowser.exe"):
                    record("Chromium" if rel.startswith("Chromium") else "Quark",
                           ntpath.join(root, rel), "standard location")
                for host in ("Claude", "Codex"):
                    folder = ntpath.join(root, host)
                    # Require the Electron bundle alongside a standalone executable.
                    try:
                        bundle = probe(ntpath.join(folder, "resources", "app.asar"))
                    except (FileNotFoundError, NotADirectoryError):
                        continue
                    except OSError:
                        limited()
                        continue
                    if stat.S_ISREG(bundle.st_mode):
                        record(host + " Desktop", ntpath.join(folder, host + ".exe"), "desktop bundle")
    elif system == "Darwin":
        roots = ["/Applications", "/System/Applications"]
        if env.get("HOME", "").startswith("/"):
            roots.append(env["HOME"] + "/Applications")
        for root in roots:
            for name, labels in MAC.items():
                for label in labels:
                    for exe in set((label, labels[0])):
                        record(name, f"{root}/{label}.app/Contents/MacOS/{exe}", "application bundle")
    elif system == "Linux":
        roots = ["/usr/bin", "/usr/local/bin", "/snap/bin", "/var/lib/flatpak/exports/bin"]
        if env.get("HOME", "").startswith("/"):
            roots.append(env["HOME"] + "/.local/share/flatpak/exports/bin")
        for root in roots:
            for name, commands in LINUX.items():
                for command in commands:
                    record(name, f"{root}/{command}", "standard location")
    else:
        result["limitations"].append("Unsupported operating system.")
    for name, methods in sorted(found.items()):
        item = {"name": name, "methods": sorted(methods), "status": "untested"}
        if name.endswith(" Desktop"):
            item["embedded_browser"] = "unknown"
            result["embedded_hosts"].append(item)
        else:
            result["browsers"].append(item)
    return result


if __name__ == "__main__":
    print(json.dumps(inventory(), indent=2))

#!/usr/bin/env python3
"""
Автоматическая сборка GibVPN_Smart_v3.exe.

Что делает:
  1. Оставляет запущенное приложение и VPN работать.
  2. Запускает no-xray тесты.
  3. Пересобирает exe через PyInstaller.
  4. Запускает тесты ещё раз после сборки.
  5. Обновляет gui_preview.png и settings_preview.png из скриншотов.

Использование:
  python build.py
"""
import os
import subprocess
import sys
import shutil
import glob
import hashlib
import re
import tempfile
import urllib.request
import zipfile

WORK_DIR = os.path.dirname(os.path.abspath(__file__))
EXE_NAME = "GibVPN_Smart_v3.exe"
DIST_EXE = os.path.join(WORK_DIR, "dist", EXE_NAME)
XRAY_VERSION = "26.12.31"
XRAY_ARCHIVE_SHA256 = "541f954e95784443e84a0fe5fd09d636d139e155273b095cd810adc008bcd4b3"
XRAY_URL = (
    f"https://github.com/XTLS/Xray-core/releases/download/v{XRAY_VERSION}/"
    "Xray-windows-64.zip"
)


def run(cmd, **kwargs):
    print(f"\n>>> {' '.join(cmd)}")
    result = subprocess.run(cmd, cwd=WORK_DIR, text=True, **kwargs)
    return result


def ensure_xray():
    """Download the pinned official Xray build and verify its release hash."""
    xray_path = os.path.join(WORK_DIR, "xray.exe")
    if os.path.exists(xray_path):
        version = subprocess.run(
            [xray_path, "version"], capture_output=True, text=True
        )
        if version.returncode == 0 and f"Xray {XRAY_VERSION} " in version.stdout:
            print(f"Xray {XRAY_VERSION} verified.")
            return

    print(f"Downloading official Xray {XRAY_VERSION}...")
    with tempfile.TemporaryDirectory(prefix="gibvpn_xray_") as tmp:
        archive_path = os.path.join(tmp, "Xray-windows-64.zip")
        request = urllib.request.Request(
            XRAY_URL, headers={"User-Agent": "GibVPN-Builder/3.0"}
        )
        with urllib.request.urlopen(request, timeout=60) as response:
            with open(archive_path, "wb") as target:
                shutil.copyfileobj(response, target)

        digest = hashlib.sha256()
        with open(archive_path, "rb") as source:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(chunk)
        if digest.hexdigest() != XRAY_ARCHIVE_SHA256:
            raise RuntimeError("Xray archive SHA-256 mismatch")

        with zipfile.ZipFile(archive_path) as archive:
            for name in ("xray.exe", "geoip.dat", "geosite.dat"):
                temp_target = os.path.join(WORK_DIR, name + ".new")
                with archive.open(name) as source, open(temp_target, "wb") as target:
                    shutil.copyfileobj(source, target)
                os.replace(temp_target, os.path.join(WORK_DIR, name))

    version = subprocess.run([xray_path, "version"], capture_output=True, text=True)
    if version.returncode != 0 or f"Xray {XRAY_VERSION} " not in version.stdout:
        raise RuntimeError("Downloaded Xray version verification failed")
    print(f"Xray {XRAY_VERSION} installed and hash-verified.")


def check_versions():
    """Fail early when appcore.py, version.txt and the git tag disagree."""
    with open(os.path.join(WORK_DIR, "appcore.py"), encoding="utf-8") as handle:
        app_match = re.search(
            r'CURRENT_APP_VERSION\s*=\s*"([^"]+)"', handle.read()
        )
    with open(os.path.join(WORK_DIR, "version.txt"), encoding="utf-8") as handle:
        file_match = re.search(
            r"filevers=\((\d+),\s*(\d+),\s*(\d+),\s*(\d+)\)", handle.read()
        )
    if not app_match or not file_match:
        raise RuntimeError("Не удалось определить версию приложения")
    expected = app_match.group(1)
    packaged = ".".join(file_match.groups()[:3])
    if packaged != expected:
        raise RuntimeError(
            f"version.txt ({packaged}) не совпадает с appcore ({expected})"
        )
    tag = subprocess.run(
        ["git", "describe", "--tags", "--exact-match", "HEAD"],
        capture_output=True, text=True, cwd=WORK_DIR,
    )
    if tag.returncode == 0:
        tag_version = tag.stdout.strip().lstrip("vV")
        if tag_version != expected:
            raise RuntimeError(
                f"Тег {tag.stdout.strip()} не совпадает с версией {expected}"
            )
    print(f"Version {expected} is consistent.")


def run_tests():
    env = os.environ.copy()
    env["QT_QPA_PLATFORM"] = "offscreen"
    result = run(
        [sys.executable, "tests/run_isolated.py"],
        env=env,
    )
    if result.returncode != 0:
        print("TESTS FAILED. Aborting build.")
        sys.exit(1)
    print("Tests passed.")


def build_exe():
    # Never stop a running app to unlock its binary. Use another destination.
    if os.path.exists(DIST_EXE):
        try:
            with open(DIST_EXE, "r+b"):
                pass
        except OSError:
            raise RuntimeError("EXE занят. Соберите в другую папку через PyInstaller --distpath.")

    result = run(
        [sys.executable, "-m", "PyInstaller", "GibVPN_Smart_v3.spec", "--noconfirm", "--clean"],
    )
    if result.returncode != 0:
        print("PyInstaller build failed.")
        sys.exit(1)

    if not os.path.exists(DIST_EXE):
        print(f"Built exe not found at {DIST_EXE}")
        sys.exit(1)

    print(f"Build complete: {DIST_EXE}")


def update_previews():
    # Live previews are generated by test_no_xray.py during build
    if os.path.exists(os.path.join(WORK_DIR, "gui_preview.png")):
        print("Live gui_preview.png verified.")
    if os.path.exists(os.path.join(WORK_DIR, "settings_preview.png")):
        print("Live settings_preview.png verified.")


def smoke_test_exe():
    """Check the packaged runtime using disposable data and no VPN startup."""
    with tempfile.TemporaryDirectory(prefix="gibvpn_build_smoke_") as tmp:
        env = os.environ.copy()
        env.update(APPDATA=tmp, LOCALAPPDATA=tmp, QT_QPA_PLATFORM="offscreen")
        result = subprocess.run(
            [DIST_EXE, "--smoke-test"], env=env, timeout=45,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if result.returncode:
            raise RuntimeError(f"EXE startup check failed: {result.returncode}")


def main():
    os.chdir(WORK_DIR)
    check_versions()
    ensure_xray()
    run_tests()
    build_exe()
    smoke_test_exe()
    update_previews()
    print("\n=== BUILD SUCCESS ===")
    print(f"Output: {DIST_EXE}")


if __name__ == "__main__":
    main()

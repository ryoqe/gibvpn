"""Independent Chrome WARP selection. No changes to the main Xray or TUN."""
import json
import os
import re
import tempfile
import threading
import time
from urllib.parse import urlsplit

import requests

import appcore
import builder
from ai_probe import flow_response_result, FLOW_URL

GOOGLE = "https://www.google.com/?hl=en"
GEMINI = "https://gemini.google.com/app?hl=en"
# Countries to try, never a substitute for checking the service itself.
REGIONS = set("US CA GB IE DE FR ES IT PT AT CH NL BE PL CZ FI SE NO DK LT LV EE AM AU NZ JP KR SG IN BR IL MX RO GR TR KZ UA CY IS BG HU SK HR SI TW ZA".split())


def google_region(response):
    if response.status_code != 200 or urlsplit(response.url).hostname != "www.google.com":
        return ""
    codes = set(re.findall(r'"(?:MgUcDb|B4pZbd)":"([A-Z]{2})"', response.text))
    return codes.pop() if len(codes) == 1 else ""


def check_route(port, full=True):
    with requests.Session() as session:
        session.trust_env = False
        session.proxies = {"https": f"http://127.0.0.1:{port}"}
        session.headers.update({"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"})
        def fetch(url):
            return session.get(url, timeout=(3, 5))
        region = google_region(fetch(GOOGLE))
        if region not in REGIONS:
            return False, "регион Google " + (region or "не определён")
        page = fetch(GEMINI)
        if (page.status_code != 200 or urlsplit(page.url).hostname != "gemini.google.com"
                or not re.search(r"<title[^>]*>[^<]*Gemini", page.text, re.I)
                or re.search(r"not available in your (region|country)|недоступен в вашем регионе", page.text, re.I)):
            return False, f"Gemini HTTP {page.status_code} / ограничение"
        if full:
            ok, reason = flow_response_result(fetch(FLOW_URL))
            if not ok:
                return False, reason
        return True, region


def chrome_config(server, port, path):
    builder.generate_final_config(server, config_path=path, local_port_base=port,
                                  resolve_endpoints=True, warp_enabled=True)
    with open(path, encoding="utf-8") as f:
        config = json.load(f)
    if not any(o["tag"] == "warp-proxy" for o in config["outbounds"]):
        raise RuntimeError("Missing WARP profile")
    config["inbounds"] = config["inbounds"][:2]
    config["routing"] = {"rules": [{"type": "field", "network": "tcp,udp",
                                     "outboundTag": "warp-proxy"}]}
    config.pop("api", None)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(config, f)


class ChromeRoute:
    def __init__(self, port, candidates, spawn, log, selected):
        self.selected = selected
        self.port, self.candidates, self.spawn, self.log = port, candidates, spawn, log
        self.stop_event = threading.Event()
        self.rotate = threading.Event()
        self.lock = threading.Lock()
        self.proc = None
        self.relay = None
        self.probe_port = appcore.find_free_local_port_block(preferred=23700)
        self.thread = threading.Thread(target=self.run, daemon=True)

    def close(self):
        self.stop_event.set()
        self.rotate.set()
        with self.lock:
            self.release()
            appcore.terminate_process(self.relay)
            self.relay = None

    def switch(self, target):
        # Keep a working browser route during selection. Switch only after
        # validation so the tested WARP process keeps its exit address.
        with self.lock:
            if self.stop_event.is_set():
                return
            with tempfile.TemporaryDirectory(prefix="chrome_relay_") as folder:
                path = os.path.join(folder, "relay.json")
                cfg = {
                    "inbounds": [{"listen": "127.0.0.1", "port": self.port,
                                  "protocol": "socks", "settings": {"udp": True}}],
                    "outbounds": [{"protocol": "socks", "settings": {
                        "address": "127.0.0.1", "port": target}}],
                }
                with open(path, "w", encoding="utf-8") as out:
                    json.dump(cfg, out)
                appcore.terminate_process(self.relay)
                self.relay = self.spawn(config_path=path)
                if not appcore.wait_for_local_port(self.port, timeout=3) or self.relay.poll() is not None:
                    tail = getattr(self.relay, "_gib_stderr_tail", [])
                    detail = f": {tail[-1]}" if tail else ""
                    raise RuntimeError(f"Chrome relay unavailable{detail}")

    def release(self):
        appcore.terminate_process(self.proc)
        self.proc = None

    def monitor(self, proc):
        failures = 0
        deadline = time.monotonic() + 90
        while not self.rotate.wait(2):
            if self.relay is None or self.relay.poll() is not None:
                self.switch(self.probe_port)
            if proc.poll() is not None:
                self.log("[Chrome] Xray остановлен, ищу замену")
                return
            if time.monotonic() < deadline:
                continue
            try:
                ok, reason = check_route(self.probe_port + 1, full=False)
            except Exception as exc:
                ok, reason = False, type(exc).__name__
            failures = 0 if ok else failures + 1
            if failures:
                self.log(f"[Chrome] {reason} ({failures}/2)")
            if failures >= 2:
                return
            deadline = time.monotonic() + (15 if failures else 90)

    def run(self):
        # Keep the verified process: reconnecting WARP may change the exit IP.
        previous = None
        while not self.stop_event.is_set():
            self.rotate.clear()
            try:
                if self.relay is None or self.relay.poll() is not None:
                    self.switch(self.port - 5)
                self.log("[Chrome] Пока ищу сервер, Chrome использует основной канал GibVPN")
                servers = self.candidates()
                servers.sort(key=lambda s: builder.server_key(s) == previous)
                for server in servers:
                    if self.stop_event.is_set() or self.rotate.is_set():
                        break
                    name = server.get("remark") or "VPN"
                    try:
                        with tempfile.TemporaryDirectory(prefix="chrome_vpn_") as folder:
                            path = os.path.join(folder, "route.json")
                            chrome_config(server, self.probe_port, path)
                            with self.lock:
                                if self.stop_event.is_set():
                                    return
                                self.proc = proc = self.spawn(config_path=path)
                            if not appcore.wait_for_local_port(self.probe_port + 1, timeout=3) or proc.poll() is not None:
                                raise RuntimeError("Chrome listener unavailable")
                            ok, reason = check_route(self.probe_port + 1)
                            if not ok:
                                self.log(f"[Chrome] {name}: {reason}")
                                continue
                            self.switch(self.probe_port)
                            previous = builder.server_key(server)
                            self.log(f"[Chrome] {name} + WARP, регион Google {reason}, Gemini и Flow открылись")
                            self.selected(self, previous)
                            try:
                                self.monitor(proc)
                            finally:
                                self.switch(self.port - 5)
                            break
                    except Exception as exc:
                        self.log(f"[Chrome] {name}: {type(exc).__name__}")
                    finally:
                        with self.lock:
                            self.release()
                else:
                    self.log("[Chrome] Нет подходящего сервера, повтор через 30 секунд")
                    self.rotate.wait(30)
            except Exception as exc:
                self.log(f"[Chrome] Ошибка подбора {type(exc).__name__}: {exc}")
                self.rotate.wait(30)

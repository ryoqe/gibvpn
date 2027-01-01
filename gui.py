import sys
import os
import subprocess
import threading
import requests
import time
import json
import shutil
import winreg
import uuid
import socket
import tempfile
import ipaddress
from concurrent.futures import ThreadPoolExecutor
from ai_probe import (FLOW_URL, flow_response_result, omni_available,
                      omni_set_provider_proxy, omni_restore_proxy,
                      omni_reset_cooldown, omni_e2e_check,
                      clear_proxy_backup, recover_proxy_backup)

import builder
from chrome_route import ChromeRoute
import appcore
from appcore import (
    APP_DIR, WORK_DIR, LOG_PATH,
    log_exception, terminate_process,
    find_default_zapret_dir, start_zapret_process, stop_zapret_process,
)

from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QPushButton, QVBoxLayout,
    QHBoxLayout, QLabel, QPlainTextEdit, QFrame, QFileDialog,
    QMessageBox, QDialog, QSystemTrayIcon, QMenu, QComboBox,
    QLineEdit
)
from PyQt6.QtGui import QPainter, QColor, QFont, QPixmap, QPalette, QIcon, QShortcut, QKeySequence, QFontDatabase
from PyQt6.QtCore import Qt, pyqtSignal, QLockFile, QTimer

from widgets import Worker, GearButton
from dialogs import (
    ZapretTestThread, SettingsDialog, PingSitesDialog,
    SubscriptionEditDialog, SubscriptionManagerDialog,
    _PingItem, _ping_color, ServerListDialog
)


# These endpoints are deliberately small, stable and geographically diverse.
# They are availability probes, not a speed test and not a subscription test.
DEFAULT_CHECK_SITES = {
    "Cloudflare": "https://cp.cloudflare.com/generate_204",
    "Google": "https://www.google.com/generate_204",
    "Yandex": "https://ya.ru",
    "Telegram": "https://telegram.org",
    "Microsoft": "https://www.msftconnecttest.com/connecttest.txt",
}


def normalize_check_sites(value):
    """Keep a useful, valid availability list and repair the old test stub."""
    if not isinstance(value, dict):
        return dict(DEFAULT_CHECK_SITES), True
    cleaned = {
        str(name).strip(): str(url).strip()
        for name, url in value.items()
        if str(name).strip() and str(url).strip().startswith(("https://", "http://"))
    }
    # A former test build accidentally persisted this single placeholder into
    # real user settings. It must never be used to select a VPN server.
    if cleaned == {"Test": "https://example.com"} or not cleaned:
        return dict(DEFAULT_CHECK_SITES), True
    return cleaned, cleaned != value


class GibVPNApp(QMainWindow):
    chrome_selected = pyqtSignal(object, str)
    reconnect_signal = pyqtSignal(object, str)
    log_signal = pyqtSignal(str)
    status_signal = pyqtSignal(str, str)
    toggle_signal = pyqtSignal(str, str, str, bool)
    show_dialog_signal = pyqtSignal(str, str, str)

    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"GibVPN {appcore.CURRENT_APP_VERSION}")
        self.resize(1120, 680)
        self.setMinimumSize(940, 560)

        self.is_running = False
        self.xray_process = None
        self.tun_process = None
        self._xray_processes = set()
        self.current_mode = "min"
        self.warp_enabled = True
        self._chrome_route = None
        self.chrome_warp = False
        self.chrome_ai = False
        self.ai_dns = ""
        self.finals_split_enabled = False
        self.manual_server = None
        self.last_connection = {}
        self._active_server = None
        self._active_server_index = 0
        self.ai_last_servers = {}
        self._ai_probe_ports = set()
        self._ai_probe_lock = threading.Lock()
        self._traffic_up = 0
        self._traffic_down = 0
        self._traffic_up_speed = 0.0
        self._traffic_down_speed = 0.0
        self._traffic_last = None
        self._traffic_thread = None

        self._connected_at = None
        self._conn_name = None
        self._conn_ping_ms = 0
        self._background_thread = None
        self._reconnect_in_progress = False
        self._crash_guard = None
        self._recovery_times = []
        self._tray = None
        self._tray_notified = False
        self._force_quit = False
        self._test_port_offset = 0
        self.custom_links = []

        # Another VPN client may already own the traditional 10808 ports.
        # Pick a complete free block before configs or proxy settings exist.
        self.local_port_base = appcore.find_free_local_port_block()
        builder.configure_local_ports(self.local_port_base)
        appcore.configure_local_proxy_ports(self.local_port_base)

        self.check_sites = dict(DEFAULT_CHECK_SITES)
        self.gpt_check_urls = {
            "ChatGPT": "https://chatgpt.com/api/auth/session",
            "OpenAI auth": "https://auth.openai.com/",
        }
        self.proxy_dict = {
            "http": appcore.LOCAL_HTTP_PROXY_URL,
            "https": appcore.LOCAL_HTTP_PROXY_URL,
        }

        self.subscriptions = []
        self.active_subscription_index = 0
        self.autostart_enabled = False
        self.auto_reconnect = True
        self.connection_mode = "proxy"
        self.use_system_proxy = True
        self.use_tun = False
        self._system_proxy_snapshot = None
        self._environment_proxy_snapshot = None
        self.sub_auto_update_hours = 24
        self._sub_update_running = False

        self.ping_timeout = 5.0
        self.ping_attempts = 3

        self.use_zapret = False
        self.zapret_dir = find_default_zapret_dir()
        self.zapret_preset = "general.bat"
        self.zapret_process = None
        self.block_quic = True

        self.overlay_color = QColor(173, 216, 230, 120)
        self.bottom_image_path = None
        self.top_image_path = None
        self.bottom_crop = 0
        self.top_crop = 0
        self.bottom_offset_x = 0
        self.bottom_offset_y = 0
        self.top_offset_x = 0
        self.top_offset_y = 0
        self.warp_file = os.path.join(WORK_DIR, "warp_domains.txt")
        self.exc_file = os.path.join(WORK_DIR, "direct_domains.txt")
        self.apps_file = os.path.join(WORK_DIR, "direct_apps.txt")
        self.vpn_apps_file = os.path.join(WORK_DIR, "vpn_apps.txt")

        self.central = QWidget(self)
        self.setCentralWidget(self.central)

        self.setup_ui()
        self._set_cyrillic_font()

        self._log_lines = []

        self.chrome_selected.connect(self._remember_chrome)
        self.reconnect_signal.connect(self._restart_vpn_from_watcher)
        self.log_signal.connect(self._log_slot)
        self.status_signal.connect(self._status_slot)
        self.toggle_signal.connect(self._toggle_slot)
        self.show_dialog_signal.connect(self._show_dialog_slot)

        self.load_settings()
        self.sync_autostart_path()
        if appcore.recover_windows_system_proxy():
            self.log("[SYSTEM] После прошлого завершения восстановлены настройки прокси Windows")
        else:
            appcore.disable_windows_system_proxy_if_ours()
        if appcore.recover_user_environment_proxy():
            self.log("[SYSTEM] После прошлого завершения восстановлен прокси приложений")
        else:
            appcore.disable_user_environment_proxy_if_ours()
        if appcore.recover_antigravity_proxy():
            self.log("[SYSTEM] Восстановлены прежние настройки Antigravity")
        else:
            appcore.disable_antigravity_proxy_if_ours()
        try:
            omni_recovery = recover_proxy_backup()
        except Exception:
            omni_recovery = "pending"
        if omni_recovery == "restored":
            self.log("[SYSTEM] Восстановлен egress OmniRoute после прошлого сбоя")
        elif omni_recovery == "pending":
            self.log("[SYSTEM] Egress OmniRoute восстановится при следующем запуске OmniRoute")
        self._setup_tray()
        self._setup_hotkeys()

        self._uptime_timer = QTimer(self)
        self._uptime_timer.timeout.connect(self._tick_uptime)
        self._uptime_timer.start(30000)

        self._sub_timer = QTimer(self)
        self._sub_timer.timeout.connect(self._maybe_auto_update_sub)
        self._sub_timer.start(15 * 60 * 1000)

        appcore.write_runtime_info()
        self.log(f"GibVPN {appcore.CURRENT_APP_VERSION} · PID {os.getpid()} · {sys.executable}")
        self.log(f"Application started. Work dir: {WORK_DIR}")
        if not os.path.exists("xray.exe"):
            self.log("WARNING: xray.exe not found in work dir!")

    def setup_ui(self):
        margin = 16
        gap = 10
        small_btn_h = 44
        big_btn_size = 74
        gear_size = 46

        self.left_panel = QWidget(self.central)
        self.left_panel.setStyleSheet("background-color: transparent;")
        self.left_layout = QVBoxLayout(self.left_panel)
        self.left_layout.setContentsMargins(0, 0, 0, 0)
        self.left_layout.setSpacing(gap)
        self.left_layout.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)

        self.btn_settings = GearButton(self.left_panel)
        self.btn_settings.setFixedSize(gear_size, gear_size)
        self.btn_settings.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_settings.setStyleSheet(f"""
            QPushButton {{
                background-color: rgba(255, 255, 255, 210);
                border: none;
                border-radius: {gear_size // 2}px;
                color: #333;
                text-align: center;
                padding: 0;
            }}
            QPushButton:hover {{ background-color: white; }}
            QPushButton:pressed {{ background-color: #e0e0e0; }}
        """)
        self.btn_settings.setToolTip("Настройки")
        self.btn_settings.clicked.connect(self.open_settings)
        self.left_layout.addWidget(self.btn_settings)

        left_btn_style = """
            QPushButton {
                font-size: 12px;
                color: #F8FAFC;
                background-color: rgba(255, 255, 255, 20);
                border: 1px solid rgba(255, 255, 255, 40);
                border-radius: 10px;
                padding: 7px 10px;
                text-align: left;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: rgba(255, 255, 255, 55);
                color: #38BDF8;
                border-color: rgba(56, 189, 248, 140);
            }
            QPushButton:pressed {
                background-color: rgba(255, 255, 255, 80);
            }
        """

        self.btn_subs_dlg = QPushButton("📦 Подписки...", self.left_panel)
        self.btn_subs_dlg.setStyleSheet(left_btn_style)
        self.btn_subs_dlg.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_subs_dlg.setToolTip("Управление подписками (добавить, обновить, выбрать активную)")
        self.btn_subs_dlg.clicked.connect(self.open_subscriptions_dialog)
        self.left_layout.addWidget(self.btn_subs_dlg)

        self.btn_servers_dlg = QPushButton("📋 Список серверов...", self.left_panel)
        self.btn_servers_dlg.setStyleSheet(left_btn_style)
        self.btn_servers_dlg.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_servers_dlg.setToolTip("Открыть список всех серверов подписки (избранное, пинг, выбор)")
        self.btn_servers_dlg.clicked.connect(self.open_servers_dialog)
        self.left_layout.addWidget(self.btn_servers_dlg)

        self.btn_ping_sites_dlg = QPushButton("🌐 Сайты для пинга...", self.left_panel)
        self.btn_ping_sites_dlg.setStyleSheet(left_btn_style)
        self.btn_ping_sites_dlg.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_ping_sites_dlg.setToolTip("Настроить список сайтов для проверки доступности в режиме МАКС")
        self.btn_ping_sites_dlg.clicked.connect(self.open_ping_sites_dialog)
        self.left_layout.addWidget(self.btn_ping_sites_dlg)

        self.btn_gpt_check = QPushButton("🧠 Проверить GPT", self.left_panel)
        self.btn_gpt_check.setStyleSheet(left_btn_style)
        self.btn_gpt_check.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_gpt_check.setToolTip("Проверить ChatGPT и OpenAI через запущенный VPN")
        self.btn_gpt_check.clicked.connect(self.on_gpt_check_clicked)
        self.left_layout.addWidget(self.btn_gpt_check)

        self.warp_link = QPushButton("🚀 WARP домены", self.left_panel)
        self.warp_link.setStyleSheet(left_btn_style)
        self.warp_link.setCursor(Qt.CursorShape.PointingHandCursor)
        self.warp_link.setToolTip("Список сайтов, идущих через туннель Cloudflare WARP")
        self.warp_link.clicked.connect(lambda: self.open_text_file("#warp"))
        self.left_layout.addWidget(self.warp_link)

        self.exc_link = QPushButton("⚡ Исключения (домены)", self.left_panel)
        self.exc_link.setStyleSheet(left_btn_style)
        self.exc_link.setCursor(Qt.CursorShape.PointingHandCursor)
        self.exc_link.setToolTip("Сайты, идущие напрямую (в обход VPN)")
        self.exc_link.clicked.connect(lambda: self.open_text_file("#exc"))
        self.left_layout.addWidget(self.exc_link)

        self.vpn_apps_link = QPushButton("🔒 Всегда через VPN (EXE)", self.left_panel)
        self.vpn_apps_link.setStyleSheet(left_btn_style)
        self.vpn_apps_link.setCursor(Qt.CursorShape.PointingHandCursor)
        self.vpn_apps_link.setToolTip("Приложения, которые TUN обязательно направляет в Xray")
        self.vpn_apps_link.clicked.connect(lambda: self.open_text_file("#vpnapps"))
        self.left_layout.addWidget(self.vpn_apps_link)

        self.apps_link = QPushButton("↪ Обход VPN (EXE)", self.left_panel)
        self.apps_link.setStyleSheet(left_btn_style)
        self.apps_link.setCursor(Qt.CursorShape.PointingHandCursor)
        self.apps_link.setToolTip("Приложения Windows, которые TUN полностью направляет в обход VPN")
        self.apps_link.clicked.connect(lambda: self.open_text_file("#apps"))
        self.left_layout.addWidget(self.apps_link)

        self.xray_cfg_link = QPushButton("🛠 Конфиг Xray", self.left_panel)
        self.xray_cfg_link.setStyleSheet(left_btn_style)
        self.xray_cfg_link.setCursor(Qt.CursorShape.PointingHandCursor)
        self.xray_cfg_link.setToolTip("Просмотр и редактирование итогового файла config.json")
        self.xray_cfg_link.clicked.connect(lambda: self.open_text_file("#xray"))
        self.left_layout.addWidget(self.xray_cfg_link)

        self.logs_panel = QWidget(self.central)
        self.logs_panel.setObjectName("logs_panel")
        self.logs_panel.setStyleSheet("""
            QWidget#logs_panel {
                background-color: rgba(15, 23, 42, 145);
                border: 1px solid rgba(255, 255, 255, 40);
                border-radius: 14px;
            }
        """)
        logs_layout = QVBoxLayout(self.logs_panel)
        logs_layout.setContentsMargins(10, 10, 10, 10)
        logs_layout.setSpacing(6)

        log_filter = QHBoxLayout()
        log_filter.setContentsMargins(0, 0, 0, 0)
        log_filter.setSpacing(6)
        log_input_style = (
            "background-color: rgba(255, 255, 255, 30);"
            "color: #FFFFFF; border: 1px solid rgba(255, 255, 255, 45);"
            "border-radius: 8px; padding: 4px 8px; font-size: 12px;"
        )
        self.log_search = QLineEdit()
        self.log_search.setPlaceholderText("Поиск в логе...")
        self.log_search.setClearButtonEnabled(True)
        self.log_search.setStyleSheet(f"QLineEdit {{ {log_input_style} }}")
        self.log_search.textChanged.connect(self._refresh_log_view)
        log_filter.addWidget(self.log_search, 1)

        self.log_level_combo = QComboBox()
        self.log_level_combo.addItems(["Все", "INFO+", "WARN+", "ERROR"])
        self.log_level_combo.setStyleSheet(
            f"QComboBox {{ {log_input_style} }}"
            "QComboBox QAbstractItemView { background-color: #0F172A; color: #FFFFFF; selection-background-color: #38BDF8; }"
        )
        self.log_level_combo.currentIndexChanged.connect(self._refresh_log_view)
        log_filter.addWidget(self.log_level_combo)
        logs_layout.addLayout(log_filter)

        log_tools = QHBoxLayout()
        log_tools.setContentsMargins(0, 0, 0, 0)
        log_tools.setSpacing(8)
        log_tool_style = """
            QPushButton {
                background-color: rgba(255, 255, 255, 30);
                color: #FFFFFF;
                border: 1px solid rgba(255, 255, 255, 45);
                border-radius: 10px;
                padding: 4px 12px;
                font-size: 12px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: rgba(255, 255, 255, 60);
                color: #38BDF8;
            }
        """
        self.btn_copy_log = QPushButton("Копировать")
        self.btn_copy_log.setStyleSheet(log_tool_style)
        self.btn_copy_log.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_copy_log.setToolTip("Скопировать весь лог в буфер обмена")
        self.btn_copy_log.clicked.connect(self.copy_log)
        log_tools.addWidget(self.btn_copy_log)

        self.btn_clear_log = QPushButton("Очистить")
        self.btn_clear_log.setStyleSheet(log_tool_style)
        self.btn_clear_log.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_clear_log.setToolTip("Очистить окно логов")
        self.btn_clear_log.clicked.connect(self.clear_log)
        log_tools.addWidget(self.btn_clear_log)
        log_tools.addStretch()
        logs_layout.addLayout(log_tools)

        self.log_box = QPlainTextEdit()
        self.log_box.setReadOnly(True)
        self.log_box.setStyleSheet(
            "QPlainTextEdit {"
            "  background-color: transparent; border: none;"
            "  font-size: 11px; color: #F1F5F9;"
            "}"
        )
        logs_layout.addWidget(self.log_box)

        self.status_frame = QFrame(self.central)
        self.status_frame.setFrameShape(QFrame.Shape.NoFrame)
        self.status_frame.setStyleSheet("background-color: transparent;")
        status_layout = QVBoxLayout(self.status_frame)
        status_layout.setContentsMargins(0, 0, 0, 0)
        status_layout.setSpacing(6)

        self.status_title = QLabel(f"GibVPN {appcore.CURRENT_APP_VERSION} · СТАТУС")
        self.status_title.setToolTip(f"Запущено из: {os.path.abspath(sys.executable)}")
        self.status_title.setStyleSheet(
            "color: #D8D8DE; font-size: 12px; font-weight: bold; letter-spacing: 1px;"
            "background-color: rgba(0,0,0,110); border-radius: 10px; padding: 4px 10px;"
        )
        self.status_title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        status_layout.addWidget(self.status_title)

        self.status_value = QLabel("STOPPED")
        self.status_value.setStyleSheet(
            "color: #B8B8C0; font-size: 12px; font-weight: bold;"
            "background-color: rgba(0,0,0,110); border-radius: 10px; padding: 6px 10px;"
        )
        self.status_value.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.status_value.setWordWrap(True)
        status_layout.addWidget(self.status_value)

        toggle_w = 288
        toggle_h = 38
        self.btn_toggle = QPushButton("СТАРТ", self.central)
        self.btn_toggle.setGeometry((self.width() - toggle_w) // 2, margin + 4, toggle_w, toggle_h)
        self.btn_toggle.setStyleSheet(self._pill_btn_style("#42A5F5"))
        self.btn_toggle.setToolTip("Запустить/остановить VPN")
        self.btn_toggle.clicked.connect(self.toggle_vpn)

        self.connection_mode_panel = QFrame(self.central)
        self.connection_mode_panel.setObjectName("connection_mode_panel")
        self.connection_mode_panel.setStyleSheet("""
            QFrame#connection_mode_panel {
                background-color: rgba(15, 23, 42, 175);
                border: 1px solid rgba(255, 255, 255, 55);
                border-radius: 14px;
            }
            QLabel {
                color: #E2E8F0;
                font-size: 11px;
                font-weight: bold;
            }
        """)
        connection_layout = QHBoxLayout(self.connection_mode_panel)
        connection_layout.setContentsMargins(8, 5, 8, 5)
        connection_layout.setSpacing(5)
        self.connection_mode_label = QLabel("ПОДКЛЮЧЕНИЕ")
        connection_layout.addWidget(self.connection_mode_label)

        self.btn_proxy_mode = QPushButton("ПРОКСИ")
        self.btn_proxy_mode.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_proxy_mode.setToolTip(
            "Системный прокси: быстрее, но работает только в приложениях с поддержкой прокси"
        )
        self.btn_proxy_mode.clicked.connect(
            lambda: self.set_connection_mode("proxy")
        )
        connection_layout.addWidget(self.btn_proxy_mode, 1)

        self.btn_tun_mode = QPushButton("ПОЛНЫЙ VPN")
        self.btn_tun_mode.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_tun_mode.setToolTip(
            "TUN: направляет весь трафик Windows через VPN и требует права администратора"
        )
        self.btn_tun_mode.clicked.connect(
            lambda: self.set_connection_mode("tun")
        )
        connection_layout.addWidget(self.btn_tun_mode, 1)
        self._update_connection_mode_buttons()

        mode_btn_size = 72
        small_btn_h = 44
        group_gap = 0

        self.bottom_panel = QWidget(self.central)
        self.bottom_panel.setStyleSheet("background-color: transparent;")
        self.bottom_layout = QHBoxLayout(self.bottom_panel)
        self.bottom_layout.setContentsMargins(0, 0, 0, 0)
        self.bottom_layout.setSpacing(6)

        self.btn_min = QPushButton("МИН", self.bottom_panel)
        self.btn_min.setFixedSize(mode_btn_size, mode_btn_size)
        self.btn_min.setStyleSheet(self._round_btn_style(selected=True))
        self.btn_min.setToolTip("Выбрать сервер с наименьшим пингом (задержкой)")
        self.btn_min.clicked.connect(self.on_min_clicked)

        self.btn_max = QPushButton("МАКС", self.bottom_panel)
        self.btn_max.setFixedSize(mode_btn_size, mode_btn_size)
        self.btn_max.setStyleSheet(self._round_btn_style(selected=False))
        self.btn_max.setToolTip("Выбрать сервер с максимальной доступностью сайтов")
        self.btn_max.clicked.connect(self.on_max_clicked)

        self.btn_speed = QPushButton("СКОРОСТЬ", self.bottom_panel)
        self.btn_speed.setFixedSize(mode_btn_size, mode_btn_size)
        self.btn_speed.setStyleSheet(self._round_btn_style(selected=False))
        self.btn_speed.setToolTip("Выбрать сервер с наибольшей скоростью скачивания (МБ/с)")
        self.btn_speed.clicked.connect(self.on_speed_clicked)

        self.btn_auto = QPushButton("ИИ", self.bottom_panel)
        self.btn_auto.setFixedSize(mode_btn_size, mode_btn_size)
        self.btn_auto.setStyleSheet(self._round_btn_style(selected=False))
        self.btn_auto.setToolTip(
            "При отдельном WARP сменить только сервер Chrome с проверкой региона Google, "
            "Gemini и Flow. Иначе запустить общий подбор по Flow."
        )
        self.btn_auto.clicked.connect(self.on_auto_clicked)

        self.btn_warp = QPushButton(self.bottom_panel)
        self.btn_warp.setCheckable(True)
        self.btn_warp.setFixedSize(90, small_btn_h)
        self.btn_warp.setStyleSheet(self._pill_btn_style())
        self.btn_warp.setToolTip(
            "Включить или отключить Cloudflare WARP для ИИ и Antigravity. "
            "Без WARP используется выбранный VPN-сервер."
        )
        self.btn_warp.clicked.connect(self.set_warp_enabled)
        self._update_warp_button()

        self.btn_ping = QPushButton("ПИНГ", self.bottom_panel)
        self.btn_ping.setFixedSize(95, small_btn_h)
        self.btn_ping.setStyleSheet(self._pill_btn_style())
        self.btn_ping.setToolTip("Проверить пинг до выбранных сервисов")
        self.btn_ping.clicked.connect(self.on_ping_clicked)

        self.bottom_layout.addWidget(self.btn_min)
        self.bottom_layout.addWidget(self.btn_max)
        self.bottom_layout.addWidget(self.btn_speed)
        self.bottom_layout.addWidget(self.btn_auto)
        self.bottom_layout.addWidget(self.btn_warp)
        self.bottom_layout.addSpacing(group_gap)
        self.bottom_layout.addWidget(self.btn_ping)
        self.bottom_layout.addStretch(1)

        self._update_mode_buttons()

    def _set_cyrillic_font(self):
        chosen = ""
        candidates = []
        fonts_dir = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts")
        for name in ("segoeui.ttf", "tahoma.ttf", "arial.ttf"):
            candidates.append(os.path.join(fonts_dir, name))
        for folder in (
            os.path.join(WORK_DIR, "assets"), WORK_DIR,
            os.path.join(APP_DIR, "assets"), APP_DIR,
        ):
            try:
                candidates.extend(
                    os.path.join(folder, f) for f in os.listdir(folder)
                    if f.lower().endswith((".ttf", ".otf"))
                )
            except Exception:
                pass
        for path in candidates:
            if not os.path.exists(path):
                continue
            fid = QFontDatabase.addApplicationFont(path)
            if fid != -1:
                fams = QFontDatabase.applicationFontFamilies(fid)
                if fams:
                    chosen = fams[0]
                    break
        font = QFont(chosen if chosen else "Segoe UI", 10)
        self.setFont(font)

    def log(self, message):
        appcore.write_session_log(message)
        self.log_signal.emit(str(message))

    def _log_slot(self, message):
        line = f"[{time.strftime('%H:%M:%S')}] {message}"
        level = self._log_level(message)
        self._log_lines.append((level, line))
        if len(self._log_lines) > 5000:
            del self._log_lines[:2500]
        if self._log_passes(level, line):
            self.log_box.appendPlainText(line)

    @staticmethod
    def _log_level(message):
        m = message.upper()
        if "CRITICAL" in m or "ERROR" in m or "FAIL" in m:
            return 3
        if "WARN" in m:
            return 2
        return 1

    def _log_passes(self, level, line):
        if level < self.log_level_combo.currentIndex():
            return False
        needle = self.log_search.text().strip().lower()
        return not needle or needle in line.lower()

    def _refresh_log_view(self):
        self.log_box.setPlainText("\n".join(
            line for level, line in self._log_lines if self._log_passes(level, line)
        ))
        bar = self.log_box.verticalScrollBar()
        bar.setValue(bar.maximum())

    def copy_log(self):
        text = self.log_box.toPlainText()
        if text:
            QApplication.clipboard().setText(text)
            self.log("Лог скопирован в буфер обмена")

    def clear_log(self):
        self.log_box.clear()
        self._log_lines.clear()
        self.log("Лог очищен")

    def set_status(self, text, color):
        self.status_signal.emit(text, color)

    _STATUS_PALETTE = {
        "green": "#7CD4FC",
        "orange": "#FFB340",
        "red": "#FF6B62",
        "gray": "#B8B8C0",
        "yellow": "#FFE066",
    }

    def _status_slot(self, text, color):
        hex_color = self._STATUS_PALETTE.get(color, color)
        self.status_value.setText(text)
        self.status_value.setStyleSheet(
            f"color: {hex_color}; font-size: 12px; font-weight: bold;"
            f"background-color: rgba(0,0,0,110); border-radius: 10px; padding: 6px 10px;"
        )

    def set_toggle(self, text, fg, hover, enabled):
        self.toggle_signal.emit(text, fg, hover, enabled)

    @staticmethod
    def _contrast_text(bg_hex):
        c = QColor(bg_hex)
        if not c.isValid():
            return "white"
        lum = 0.299 * c.red() + 0.587 * c.green() + 0.114 * c.blue()
        return "#102A43" if lum > 140 else "white"

    def _toggle_slot(self, text, fg, hover, enabled):
        self.btn_toggle.setText(text)
        fg_text = self._contrast_text(fg)
        self.btn_toggle.setStyleSheet(f"""
            QPushButton {{
                background-color: {fg};
                border: none;
                border-radius: 14px;
                font-size: 14px;
                font-weight: bold;
                color: {fg_text};
                text-align: center;
                padding: 0;
            }}
            QPushButton:hover {{ background-color: {hover}; }}
            QPushButton:disabled {{ background-color: rgba(120,120,120,150); color: white; }}
        """)
        self.btn_toggle.setEnabled(enabled)

    def _show_dialog_slot(self, kind, title, text):
        if kind == "critical":
            QMessageBox.critical(self, title, text)
        elif kind == "warning":
            QMessageBox.warning(self, title, text)
        else:
            QMessageBox.information(self, title, text)

    def _update_mode_buttons(self):
        self.btn_min.setStyleSheet(self._round_btn_style(selected=(self.current_mode == "min")))
        self.btn_max.setStyleSheet(self._round_btn_style(selected=(self.current_mode == "max")))
        self.btn_speed.setStyleSheet(self._round_btn_style(selected=(self.current_mode == "speed")))
        self.btn_auto.setStyleSheet(self._round_btn_style(selected=(self.current_mode == "auto")))

    def _set_mode_buttons_enabled(self, enabled):
        for button in (self.btn_min, self.btn_max, self.btn_speed, self.btn_auto, self.btn_warp):
            button.setEnabled(enabled)

    def _update_warp_button(self):
        self.btn_warp.setChecked(self.warp_enabled)
        self.btn_warp.setText("WARP ВКЛ" if self.warp_enabled else "WARP ВЫКЛ")

    def set_warp_enabled(self, enabled):
        self.warp_enabled = bool(enabled)
        self._update_warp_button()
        self.save_settings()
        self.log(f"[WARP] {'Включён' if self.warp_enabled else 'Выключен'}")
        if self.is_running and self._active_server:
            server, index = self._active_server, self._active_server_index
            self.stop_vpn()
            self._run_vpn_worker(lambda: self._start_best_server(server, index, 0))

    def set_finals_split_enabled(self, enabled):
        """Save the next connection's game profile without touching a live match."""
        self.finals_split_enabled = bool(enabled)
        self.save_settings()
        state = "Включён" if self.finals_split_enabled else "Выключен"
        self.log(f"[THE FINALS] {state}; применится при следующем подключении полного VPN")

    def connect_server(self, server, index=0):
        """Connect to exactly this server; never enter automatic selection."""
        if getattr(self, "_worker", None) and self._worker.isRunning():
            self.log("[UI] Дождитесь завершения текущего подключения")
            return False
        self.manual_server = server
        self._servers = [server]
        self.save_settings()
        if self.is_running:
            self.stop_vpn()
        if self.connection_mode == "tun" and not appcore.is_windows_admin():
            self._restart_for_tun_admin(start_vpn=True)
            return True
        self._run_vpn_worker(lambda: self._start_best_server(server, index, 0))
        return True

    @staticmethod
    def _connection_mode_button_style(selected):
        if selected:
            return """
                QPushButton {
                    background-color: #38BDF8;
                    color: #082F49;
                    border: none;
                    border-radius: 9px;
                    padding: 6px 10px;
                    font-size: 11px;
                    font-weight: bold;
                }
                QPushButton:hover { background-color: #7DD3FC; }
                QPushButton:disabled { background-color: #64748B; color: #E2E8F0; }
            """
        return """
            QPushButton {
                background-color: rgba(255, 255, 255, 22);
                color: #CBD5E1;
                border: 1px solid rgba(255, 255, 255, 35);
                border-radius: 9px;
                padding: 6px 10px;
                font-size: 11px;
                font-weight: bold;
            }
            QPushButton:hover { background-color: rgba(255, 255, 255, 50); color: white; }
            QPushButton:disabled { color: #94A3B8; }
        """

    def _update_connection_mode_buttons(self):
        if not hasattr(self, "btn_proxy_mode"):
            return
        is_tun = self.connection_mode == "tun"
        self.btn_proxy_mode.setStyleSheet(
            self._connection_mode_button_style(not is_tun)
        )
        self.btn_tun_mode.setStyleSheet(
            self._connection_mode_button_style(is_tun)
        )

    def _apply_connection_mode(self, mode):
        """Keep the legacy flags normalized for old backups/builds."""
        self.connection_mode = "tun" if mode == "tun" else "proxy"
        self.use_tun = self.connection_mode == "tun"
        self.use_system_proxy = self.connection_mode == "proxy"
        self._update_connection_mode_buttons()

    def _restart_for_tun_admin(self, start_vpn=False):
        self.save_settings()
        self.set_status("ЗАПРОС ПРАВ АДМИНИСТРАТОРА...", "orange")
        self.log("[TUN] Перезапуск GibVPN с правами администратора")
        QApplication.processEvents()
        extra_args = ["--start-vpn"] if start_vpn else None
        if appcore.restart_as_windows_admin(extra_args=extra_args):
            self._force_quit = True
            QTimer.singleShot(0, self.close)
            return True

        self.set_status("TUN НЕ ЗАПУЩЕН", "red")
        QMessageBox.warning(
            self,
            "Нужны права администратора",
            "Windows не разрешила перезапуск с правами администратора. "
            "Полный VPN не запускался, настройки Интернета не изменялись.",
        )
        return False

    def set_connection_mode(self, mode):
        mode = "tun" if mode == "tun" else "proxy"
        if mode == self.connection_mode:
            self._update_connection_mode_buttons()
            return

        was_running = self.is_running
        if was_running:
            self.stop_vpn()

        self._apply_connection_mode(mode)
        self.save_settings()
        self.log(
            "[UI] Режим подключения: полный VPN (TUN)"
            if mode == "tun"
            else "[UI] Режим подключения: системный прокси"
        )

        if mode == "tun" and not appcore.is_windows_admin():
            self._restart_for_tun_admin(start_vpn=was_running)
        elif was_running:
            QTimer.singleShot(200, self._start_current_mode)

    def _start_current_mode(self, resume_last=True):
        if self.manual_server:
            server = self.manual_server
            self._servers = [server]
            self._run_vpn_worker(lambda: self._start_best_server(server, 0, 0))
        elif self.current_mode == "max":
            self._run_vpn_worker(lambda: self._resume_last_or_select(self.smart_start_max_availability) if resume_last else self.smart_start_max_availability())
        elif self.current_mode == "speed":
            self._run_vpn_worker(lambda: self._resume_last_or_select(self.smart_start_speed) if resume_last else self.smart_start_speed())
        elif self.current_mode == "auto":
            self._run_vpn_worker(self.smart_start_auto)
        else:
            self._run_vpn_worker(lambda: self._resume_last_or_select(self.smart_start_vpn) if resume_last else self.smart_start_vpn())

    def _resume_last_or_select(self, select):
        """Ordinary Start resumes a known server; explicit AI keeps its own checks."""
        self.set_status("Ожидаю готовность сети Windows…", "orange")
        if not appcore.wait_for_network_ready():
            raise RuntimeError("Windows ещё не подключился к сети. VPN не менял маршруты; повторите запуск после подключения сети.")
        last = self.last_connection
        if (last.get("mode") != self.current_mode or
                last.get("connection_mode") != self.connection_mode):
            select()
            return
        servers, sub = self._collect_servers_for_start()
        for index, server in enumerate(servers or []):
            key = builder.server_key(server)
            if key != last.get("server_key") or self._server_state(sub, key) == "blocked":
                continue
            self.set_status("Подключаю последний рабочий сервер…", "orange")
            try:
                self._start_best_server(server, index, 0, verify_before_tun=True)
                return
            except Exception:
                self.log("[START] Последний сервер недоступен; подбираю другой")
                self._reap_xray(self.xray_process)
                self.xray_process = None
                break
        select()

    def on_min_clicked(self):
        self.manual_server = None
        self.current_mode = "min"
        self.save_settings()
        self._update_mode_buttons()
        self.log("Режим VPN: МИН (быстрый пинг)")
        if self.is_running:
            self.stop_vpn()
            self._start_current_mode(resume_last=False)

    def on_max_clicked(self):
        self.manual_server = None
        self.current_mode = "max"
        self.save_settings()
        self._update_mode_buttons()
        self.log("Режим VPN: МАКС (максимальная доступность)")
        if self.is_running:
            self.stop_vpn()
            self._start_current_mode(resume_last=False)

    def on_speed_clicked(self):
        self.manual_server = None
        self.current_mode = "speed"
        self.save_settings()
        self._update_mode_buttons()
        self.log("Режим VPN: СКОРОСТЬ (выбор самого быстрого)")
        if self.is_running:
            self.stop_vpn()
            self._start_current_mode(resume_last=False)

    def _chrome_candidates(self):
        servers, sub = self._collect_servers_for_start()
        preferred = self.ai_last_servers.get("chrome_warp", [])
        if not isinstance(preferred, list):
            preferred = []
        allowed = {}
        for server in servers or []:
            key = builder.server_key(server)
            # Explicit Chrome-only exceptions are scoped to this subscription
            # and exact labels. Shared server keys can represent multiple nodes.
            label = server.get("remark", "").strip()
            exceptions = self.ai_last_servers.get("chrome_exceptions", {})
            allow = label in exceptions.get(key, []) if isinstance(exceptions, dict) else False
            if key and (self._server_state(sub, key) != "blocked" or allow):
                allowed.setdefault(key, server)
        return [allowed[k] for k in sorted(allowed, key=lambda k:
                preferred.index(k) if k in preferred else len(preferred))]

    def _remember_chrome(self, route, key):
        if route is self._chrome_route:
            old = self.ai_last_servers.get("chrome_warp", [])
            self.ai_last_servers["chrome_warp"] = [key] + [k for k in old if k != key][:7]
            self.save_settings()

    def on_auto_clicked(self):
        if self.is_running and self._chrome_route is not None:
            self.log("[Chrome] ИИ: ищу другой сервер только для Chrome")
            self._chrome_route.rotate.set()
            return
        self.manual_server = None
        self.current_mode = "auto"
        self.save_settings()
        self._update_mode_buttons()
        self.log("Режим VPN: ИИ — поиск по доступу к Google Flow")
        if self.is_running:
            self.stop_vpn()
        self._start_current_mode()

    def _run_vpn_worker(self, fn):
        self.set_toggle("СТОП", "#1F4E79", "#2A6299", False)
        # Do not allow a second selection worker to start while the previous
        # mode is still probing servers. Otherwise an AI worker can continue
        # logging/testing after the user has already clicked MIN/MAX/SPEED.
        self._set_mode_buttons_enabled(False)
        self.btn_proxy_mode.setEnabled(False)
        self.btn_tun_mode.setEnabled(False)
        self._worker = Worker(fn)
        self._worker.error.connect(lambda e: (self.log(f"CRITICAL ERROR: {e}"),
                                              self.set_status(f"Error: {e}", "red"),
                                              self.set_toggle("СТАРТ", "#42A5F5", "#64B5F6", True)))
        self._worker.finished.connect(
            lambda: (
                self.btn_proxy_mode.setEnabled(True),
                self.btn_tun_mode.setEnabled(True),
                self._set_mode_buttons_enabled(True),
            )
        )
        self._worker.start()

    def toggle_vpn(self):
        # Space is a window shortcut, so it must not steal typing in the
        # log search field or any other text input.
        if isinstance(QApplication.focusWidget(), (QLineEdit, QPlainTextEdit)):
            return
        if not self.is_running:
            if self.connection_mode == "tun" and not appcore.is_windows_admin():
                self._restart_for_tun_admin(start_vpn=True)
                return
            self.log("[UI] Запуск VPN...")
            self.set_toggle("ЗАПУСК...", "#FFA000", "#FFB300", False)
            self._start_current_mode()
        else:
            self.log("[UI] Остановка VPN...")
            self.is_running = False
            self.stop_vpn()

    def closeEvent(self, event):
        self.save_settings()
        if not self._force_quit and self._tray is not None:
            event.ignore()
            self.hide()
            if not self._tray_notified:
                self._tray_notified = True
                self._tray.showMessage(
                    "GibVPN",
                    "Приложение свёрнуто в трей. Для выхода используйте меню иконки.",
                    QSystemTrayIcon.MessageIcon.Information,
                    3000,
                )
            return
        self.is_running = False
        self.stop_vpn()
        appcore.disable_windows_system_proxy_if_ours()
        appcore.disable_user_environment_proxy_if_ours()
        appcore.disable_antigravity_proxy_if_ours()
        event.accept()

    def _make_tray_icon(self):
        pix = QPixmap(64, 64)
        pix.fill(Qt.GlobalColor.transparent)
        painter = QPainter(pix)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor("#007AFF"))
        painter.drawEllipse(4, 4, 56, 56)
        painter.setPen(QColor("white"))
        painter.setFont(QFont(self.font().family(), 26, QFont.Weight.Bold))
        painter.drawText(pix.rect(), Qt.AlignmentFlag.AlignCenter, "G")
        painter.end()
        return QIcon(pix)

    def _setup_tray(self):
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        self._tray = QSystemTrayIcon(self._make_tray_icon(), self)
        self._tray.setToolTip(f"GibVPN {appcore.CURRENT_APP_VERSION}")

        menu = QMenu()
        act_show = menu.addAction("Показать")
        act_show.triggered.connect(self._tray_show_window)
        act_toggle = menu.addAction("Старт / Стоп")
        act_toggle.triggered.connect(self.toggle_vpn)
        menu.addSeparator()
        act_quit = menu.addAction("Выход")
        act_quit.triggered.connect(self._quit_from_tray)
        self._tray.setContextMenu(menu)

        self._tray.activated.connect(self._on_tray_activated)
        self._tray.show()

    def _tray_show_window(self):
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def _on_tray_activated(self, reason):
        if reason == QSystemTrayIcon.ActivationReason.Trigger:
            if self.isVisible():
                self.hide()
            else:
                self._tray_show_window()

    def _quit_from_tray(self):
        self._force_quit = True
        self.close()

    def _setup_hotkeys(self):
        QShortcut(QKeySequence("Ctrl+R"), self, activated=self.update_active_subscription_bg)
        QShortcut(QKeySequence("Ctrl+S"), self, activated=self.open_settings)
        self._space_shortcut = QShortcut(
            QKeySequence(Qt.Key.Key_Space), self, activated=self.toggle_vpn
        )
        app = QApplication.instance()
        if app is not None:
            app.focusChanged.connect(self._update_space_shortcut)

    def _update_space_shortcut(self, _old, new):
        # A disabled shortcut lets Space type normally in the log search.
        if getattr(self, "_space_shortcut", None) is not None:
            self._space_shortcut.setEnabled(
                not isinstance(new, (QLineEdit, QPlainTextEdit))
            )

    def update_active_subscription_bg(self):
        if self.active_subscription_index == -1:
            self.update_all_subscriptions_bg()
            return
        sub = self._active_subscription()
        if not sub or not sub.get("url"):
            self.log("Нет активной подписки с URL для обновления")
            return
        if self._sub_update_running:
            self.log("Обновление подписки уже выполняется...")
            return
        self._sub_update_running = True
        self.log(f"Обновление подписки «{sub.get('name', 'Без имени')}»...")

        def work():
            try:
                self.update_subscription(sub["url"], sub)
            finally:
                self._sub_update_running = False

        threading.Thread(target=work, daemon=True).start()

    def update_all_subscriptions_bg(self, subscriptions=None):
        if self._sub_update_running:
            self.log("Обновление подписок уже выполняется...")
            return
        subs = [s for s in (self.subscriptions if subscriptions is None else subscriptions) if s.get("url")]
        if not subs:
            self.log("Нет подписок с URL для обновления")
            return
        self._sub_update_running = True
        self.log(f"[SUBS] Фоновое обновление подписок ({len(subs)})...")

        def work():
            try:
                def upd(sub):
                    try:
                        ok, details = self.update_subscription(sub["url"], sub)
                    except Exception as e:
                        ok, details = False, str(e)
                    return (sub.get("name", "Без имени"), ok, details)

                with ThreadPoolExecutor(max_workers=min(5, len(subs))) as pool:
                    results = list(pool.map(upd, subs))
                ok_count = sum(1 for _, ok, _ in results if ok)
                self.log(f"[SUBS] Фоновое обновление завершено: успешно {ok_count}/{len(results)}")
            finally:
                self._sub_update_running = False

        threading.Thread(target=work, daemon=True).start()

    def _maybe_auto_update_sub(self):
        if not self.sub_auto_update_hours:
            return
        # Check all subscriptions for expiration
        expired_subs = []
        for s in self.subscriptions:
            if not s.get("url"):
                continue
            last = s.get("updated_at", 0)
            if time.time() - last >= self.sub_auto_update_hours * 3600:
                expired_subs.append(s)

        if not expired_subs:
            return

        self.log(f"[AUTO] Устарели подписки ({len(expired_subs)} шт. >{self.sub_auto_update_hours}ч), обновляю...")
        if not self._sub_update_running:
            self.update_all_subscriptions_bg(expired_subs)

    def _running_status_text(self):
        name = self._conn_name or "?"
        if 0 < self._conn_ping_ms < 5000:
            ping_str = f"{self._conn_ping_ms}ms"
        elif self._conn_ping_ms == 0:
            ping_str = "пинг не измерен"
        else:
            ping_str = ">5s"
        parts = [f"RUNNING • {name} • {ping_str}"]
        if self._connected_at:
            secs = int(time.time() - self._connected_at)
            hours, rem = divmod(secs, 3600)
            mins, s = divmod(rem, 60)
            up = f"{hours}ч {mins:02d}м" if hours else f"{mins}м {s:02d}с"
            parts.append(up)
        if self._traffic_up or self._traffic_down:
            down = self._fmt_bytes(self._traffic_down).replace(" ", "")
            up_b = self._fmt_bytes(self._traffic_up).replace(" ", "")
            parts.append(f"↓{down} ↑{up_b}")
            if self._traffic_down_speed or self._traffic_up_speed:
                ds = self._fmt_bytes(self._traffic_down_speed).replace(" ", "")
                us = self._fmt_bytes(self._traffic_up_speed).replace(" ", "")
                parts.append(f"↓{ds}/s ↑{us}/s")
        return " • ".join(parts)

    def _tick_uptime(self):
        if self.is_running and self._connected_at:
            self.set_status(self._running_status_text(), "green")
            appcore.write_session_log(f"[HEARTBEAT] GUI {os.getpid()} connection active")

    def _spawn_xray(self, is_test=False, config_path=None):
        xray_exe = os.path.join(WORK_DIR, "xray.exe")
        if not os.path.exists(xray_exe):
            xray_exe = "xray.exe"
        config_path = config_path or os.path.join(WORK_DIR, "config.json")
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        proc = subprocess.Popen(
            [xray_exe, "run", "-c", config_path],
            cwd=WORK_DIR,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            startupinfo=startupinfo
        )
        proc._gib_stderr_tail = []

        def _drain_stderr(p):
            try:
                for raw in iter(p.stderr.readline, b""):
                    line = raw.decode("utf-8", errors="replace").strip()
                    if line:
                        p._gib_stderr_tail.append(line)
                        if len(p._gib_stderr_tail) > 8:
                            del p._gib_stderr_tail[:-8]
            except Exception:
                pass

        threading.Thread(target=_drain_stderr, args=(proc,), daemon=True).start()
        appcore.attach_process_to_app_job(proc)
        if is_test:
            self._xray_processes.add(proc)
        return proc

    def _spawn_tun(self, route_exclude_addresses=None, finals_split_enabled=False):
        singbox_exe = appcore.find_singbox_exe()
        if not singbox_exe:
            raise RuntimeError("sing-box.exe не найден в папке программы")
        # Do not reuse a fixed Wintun interface name. Windows may keep the
        # adapter from a crashed/forced-stopped sing-box process, in which case
        # the next start fails before any server or mode is involved.
        interface_name = f"gibvpn-{uuid.uuid4().hex[:8]}"
        # ...а случайного имени мало: мёртвый адаптер прошлого запуска держит
        # IPv4-адрес туннеля, и новый sing-box умирает с «The object already
        # exists», оставляя полумёртвый туннель и висящие маршруты/DNS. Чистим.
        removed = appcore.remove_stale_gibvpn_adapters()
        if removed:
            self.log(f"[TUN] Удалены остатки прошлых запусков: {', '.join(removed)}")
        config_path = builder.generate_tun_config(
            route_exclude_addresses, interface_name=interface_name,
            ai_dns=getattr(self, "ai_dns", ""),
            chrome_warp=getattr(self, "chrome_warp", False) is True and self.use_tun,
            chrome_ai=getattr(self, "chrome_ai", False) is True and not getattr(self, "chrome_warp", False),
            finals_split_enabled=finals_split_enabled,
        )
        self.log(f"[TUN] Starting interface {interface_name}")
        proc = subprocess.Popen(
            [singbox_exe, "run", "-c", config_path],
            cwd=os.path.dirname(singbox_exe),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        appcore.attach_process_to_app_job(proc)
        # Only verify the local engine. External health sites are not a valid
        # startup gate: a slow/blocked probe used to tear down a healthy VPN.
        time.sleep(1.0)
        if proc.poll() is not None:
            error = (proc.stderr.read() or b"").decode("utf-8", errors="replace").strip()
            raise RuntimeError(error or "sing-box не смог создать TUN-адаптер")
        return proc

    def _watch_tun_process(self, proc):
        """Fail closed if the TUN engine exits after a successful launch."""
        last_lines = []
        try:
            if proc.stderr:
                for raw_line in iter(proc.stderr.readline, b""):
                    line = raw_line.decode("utf-8", errors="replace").strip()
                    if line:
                        last_lines.append(line)
                        last_lines = last_lines[-5:]
            return_code = proc.wait()
        except Exception:
            return_code = proc.poll()

        if not self.is_running or self.tun_process is not proc:
            return

        details = last_lines[-1] if last_lines else f"код завершения {return_code}"
        self.reconnect_signal.emit(proc, f"sing-box остановлен ({details})")

    def _reap_xray(self, proc):
        if proc is not None:
            try:
                proc.kill()
                proc.wait(timeout=0.5)
            except Exception:
                pass
            self._xray_processes.discard(proc)

    def kill_orphaned_xray(self):
        for proc in list(self._xray_processes):
            if proc != self.xray_process:
                try:
                    proc.kill()
                    proc.wait(timeout=0.5)
                except Exception:
                    pass
                self._xray_processes.discard(proc)

    def _smart_start_guard(self, inner, label):
        try:
            self._reconnect_in_progress = True
            inner()
        except Exception as e:
            log_exception(f"{label} crashed")
            self.set_status(f"Error: {e}", "red")
            self.log(f"CRITICAL ERROR: {e}")
            self.log(f"Details saved to {LOG_PATH}")
            self.is_running = False
            self.set_toggle("СТАРТ", "#42A5F5", "#64B5F6", True)
        finally:
            self._reconnect_in_progress = False

    def smart_start_vpn(self):
        self._smart_start_guard(self._smart_start_vpn_inner, "smart_start_vpn")

    def _smart_start_vpn_inner(self):
        self.set_status("PARSING SERVERS...", "orange")

        xray_exe = os.path.join(WORK_DIR, "xray.exe")
        if not os.path.exists(xray_exe) and not shutil.which("xray.exe"):
            self.set_status("Error: xray.exe not found", "red")
            self.log(f"ERROR: xray.exe не найден в {WORK_DIR}!")
            self.is_running = False
            self.set_toggle("СТАРТ", "#42A5F5", "#64B5F6", True)
            self.show_dialog_signal.emit(
                "critical", "Ошибка запуска",
                f"Файл xray.exe не найден в папке программы:\n{WORK_DIR}\n\nПожалуйста, убедитесь, что xray.exe расположен рядом с приложением."
            )
            return

        servers, sub = self._collect_servers_for_start()
        if servers is None:
            self.is_running = False
            self.set_toggle("СТАРТ", "#42A5F5", "#64B5F6", True)
            self.show_dialog_signal.emit(
                "warning", "Нет доступных серверов",
                "У вас пока не добавлено ни одной подписки и нет своих серверов!\n\n"
                "Пожалуйста, нажмите «Список серверов...» или «Настройки» и добавьте URL подписки или VLESS/VMESS ссылку."
            )
            return
        self._servers = servers

        favorites, regular, blocked = self._filter_servers(servers, sub)
        self.log(f"[CORE] Subscription '{sub.get('name') if sub else 'свои серверы'}': {len(servers)} servers, {len(favorites)} favorite, {len(regular)} regular, {len(blocked)} blocked")
        for i, srv in enumerate(servers[:5]):
            self.log(f"[CORE] Server {i}: {builder.server_key(srv)}")
        if len(servers) > 5:
            self.log(f"[CORE] ... and {len(servers) - 5} more servers")

        favorite_pairs = [(i, s) for i, s in enumerate(servers) if s in favorites]
        regular_pairs = [(i, s) for i, s in enumerate(servers) if s in regular]

        best_index = None
        best_server = None
        best_ping = 999.0
        source = "favorite"

        if favorite_pairs:
            self.set_status(f"TESTING {len(favorite_pairs)} FAVORITE SERVERS...", "orange")
            self.log(f"[CORE] Testing favorite servers first")
            fav_results = self._run_ping_test(favorite_pairs)
            if fav_results:
                fav_results.sort(key=lambda item: item[1])
                best_index, best_ping = fav_results[0]
                best_server = servers[best_index]
                self.log(f"[CORE] Best favorite server: #{best_index}, {int(best_ping * 1000)}ms")

        if best_server is None and regular_pairs:
            if favorite_pairs:
                self.log("[CORE] No favorite server responded, testing regular servers")
            self.set_status(f"TESTING {len(regular_pairs)} REGULAR SERVERS...", "orange")
            reg_results = self._run_ping_test(regular_pairs)
            if reg_results:
                reg_results.sort(key=lambda item: item[1])
                best_index, best_ping = reg_results[0]
                best_server = servers[best_index]
                source = "regular"
                self.log(f"[CORE] Best regular server: #{best_index}, {int(best_ping * 1000)}ms")

        if best_server is None:
            self.set_status("ALL SERVERS ARE DEAD!", "red")
            self.log("CRITICAL ERROR: All available servers failed the ping test.")
            self.is_running = False
            self.set_toggle("СТАРТ", "#42A5F5", "#64B5F6", True)
            return

        ping_ms = int(best_ping * 1000)
        self.set_status("GENERATING FINAL CONFIG...", "orange")
        self.log("[CORE] Generating final routing config...")
        self._start_best_server(best_server, best_index, ping_ms)


    def smart_start_max_availability(self):
        self._smart_start_guard(self._smart_start_max_inner, "smart_start_max_availability")

    def _smart_start_max_inner(self):
        self.set_status("PARSING SERVERS...", "orange")

        xray_exe = os.path.join(WORK_DIR, "xray.exe")
        if not os.path.exists(xray_exe) and not shutil.which("xray.exe"):
            self.set_status("Error: xray.exe not found", "red")
            self.log(f"ERROR: xray.exe не найден в {WORK_DIR}!")
            self.is_running = False
            self.set_toggle("СТАРТ", "#42A5F5", "#64B5F6", True)
            self.show_dialog_signal.emit(
                "critical", "Ошибка запуска",
                f"Файл xray.exe не найден в папке программы:\n{WORK_DIR}\n\nПожалуйста, убедитесь, что xray.exe расположен рядом с приложением."
            )
            return

        servers, sub = self._collect_servers_for_start()
        if servers is None:
            self.is_running = False
            self.set_toggle("СТАРТ", "#42A5F5", "#64B5F6", True)
            self.show_dialog_signal.emit(
                "warning", "Нет доступных серверов",
                "У вас пока не добавлено ни одной подписки и нет своих серверов!\n\n"
                "Пожалуйста, нажмите «Список серверов...» или «Настройки» и добавьте URL подписки или VLESS/VMESS ссылку."
            )
            return
        self._servers = servers

        favorites, regular, blocked = self._filter_servers(servers, sub)
        self.log(f"[CORE] Subscription '{sub.get('name') if sub else 'свои серверы'}': {len(servers)} servers, {len(favorites)} favorite, {len(regular)} regular, {len(blocked)} blocked")
        sites = ", ".join(self.check_sites.keys())
        self.log(f"[CORE] Target sites: {sites}")

        favorite_pairs = [(i, s) for i, s in enumerate(servers) if s in favorites]
        regular_pairs = [(i, s) for i, s in enumerate(servers) if s in regular]

        best_index = None
        best_server = None
        best_metric = (0, 999.0)
        source = "favorite"

        if favorite_pairs:
            self.set_status(f"TESTING {len(favorite_pairs)} FAVORITE SERVERS...", "orange")
            self.log(f"[CORE] Testing favorite servers first")
            fav_results = self._run_availability_test(favorite_pairs)
            if fav_results:
                fav_results.sort(key=lambda item: (-item[1], item[2]))
                best_index, best_count, best_ping = fav_results[0]
                best_server = servers[best_index]
                best_metric = (best_count, best_ping)
                self.log(f"[CORE] Best favorite server: #{best_index}, {best_count}/{len(self.check_sites)} sites, avg {int(best_ping * 1000)}ms")

        if best_server is None and regular_pairs:
            if favorite_pairs:
                self.log("[CORE] No favorite server responded, testing regular servers")
            self.set_status(f"TESTING {len(regular_pairs)} REGULAR SERVERS...", "orange")
            reg_results = self._run_availability_test(regular_pairs)
            if reg_results:
                reg_results.sort(key=lambda item: (-item[1], item[2]))
                best_index, best_count, best_ping = reg_results[0]
                best_server = servers[best_index]
                best_metric = (best_count, best_ping)
                source = "regular"
                self.log(f"[CORE] Best regular server: #{best_index}, {best_count}/{len(self.check_sites)} sites, avg {int(best_ping * 1000)}ms")

        if best_server is None:
            self.set_status("ALL SERVERS ARE DEAD!", "red")
            self.log("CRITICAL ERROR: All available servers failed availability test.")
            self.is_running = False
            self.set_toggle("СТАРТ", "#42A5F5", "#64B5F6", True)
            return

        ping_ms = int(best_metric[1] * 1000)
        self.set_status("GENERATING FINAL CONFIG...", "orange")
        self.log("[CORE] Generating final routing config...")
        self._start_best_server(best_server, best_index, ping_ms)


    def smart_start_speed(self):
        self._smart_start_guard(self._smart_start_speed_inner, "smart_start_speed")

    def _smart_start_speed_inner(self):
        self.is_running = True
        self._connected_at = None

        if not os.path.exists(os.path.join(WORK_DIR, "xray.exe")) and not os.path.exists("xray.exe"):
            self.set_status("Error: xray.exe not found", "red")
            self.log(f"ERROR: xray.exe не найден в {WORK_DIR}!")
            self.is_running = False
            self.set_toggle("СТАРТ", "#42A5F5", "#64B5F6", True)
            return

        servers, sub = self._collect_servers_for_start()
        if servers is None:
            self.is_running = False
            self.set_toggle("СТАРТ", "#42A5F5", "#64B5F6", True)
            return
        self._servers = servers

        favorites, regular, blocked = self._filter_servers(servers, sub)
        candidates = [(i, s) for i, s in enumerate(servers) if s in favorites]
        if not candidates:
            ping_results = self._run_ping_test([(i, s) for i, s in enumerate(servers) if s in regular])
            if ping_results:
                ping_results.sort(key=lambda x: x[1])
                top_indices = [idx for idx, _ in ping_results[:5]]
                candidates = [(i, servers[i]) for i in top_indices]

        if not candidates:
            self.set_status("NO SERVERS RESPONDED", "red")
            self.is_running = False
            self.set_toggle("СТАРТ", "#42A5F5", "#64B5F6", True)
            return

        self.set_status(f"SPEED-TESTING {len(candidates)} SERVERS...", "orange")
        self.log(f"[SPEED] Testing download speed of {len(candidates)} candidate servers...")

        best_index = None
        best_server = None
        best_bps = -1.0

        for orig_i, srv in candidates:
            proc = None
            port_base = None
            try:
                port_base = appcore.find_free_local_port_block(preferred=19000)
                with tempfile.TemporaryDirectory(prefix="gibvpn_speed_") as tmp:
                    cfg_path = os.path.join(tmp, "speed.json")
                    builder.generate_final_config(
                        srv, use_zapret=False, block_quic=True,
                        warp_enabled=False, config_path=cfg_path,
                        local_port_base=port_base,
                    )
                    proc = self._spawn_xray(is_test=True, config_path=cfg_path)
                    if not appcore.wait_for_local_port(port_base, timeout=3.0) or proc.poll() is not None:
                        self.log(f"[SPEED] Server #{orig_i}: тестовый канал не запустился")
                        continue
                    speed_bps, sp_str = builder.measure_server_speed(port_base)
                key = builder.server_key(srv)
                self.log(f"[SPEED] Server #{orig_i} ({key}): {sp_str}")
                if sub:
                    sub.setdefault("speeds", {})[key] = speed_bps
                if speed_bps > best_bps:
                    best_bps = speed_bps
                    best_index = orig_i
                    best_server = srv
            except Exception as e:
                self.log(f"[SPEED] Server #{orig_i} test failed: {e}")
            finally:
                if proc is not None:
                    self._reap_xray(proc)

        if best_server is None or best_bps <= 0:
            best_index, best_server = candidates[0]
            best_bps = 0.0
            self.log(
                f"[SPEED] Тест скорости не удался ни на одном кандидате; "
                f"подключаю лучший по пингу (#{best_index})"
            )
        else:
            self.log(f"[SPEED] Winner: #{best_index} ({builder.fmt_speed(best_bps)})")
        self._start_best_server(best_server, best_index, 0)

    def smart_start_auto(self):
        self._smart_start_guard(self._smart_start_auto_inner, "smart_start_auto")

    def _smart_start_auto_inner(self):
        self.is_running = True
        self._connected_at = None

        if not os.path.exists(os.path.join(WORK_DIR, "xray.exe")) and not os.path.exists("xray.exe"):
            self.set_status("Error: xray.exe not found", "red")
            self.log(f"ERROR: xray.exe не найден в {WORK_DIR}!")
            self.is_running = False
            self.set_toggle("СТАРТ", "#42A5F5", "#64B5F6", True)
            return

        servers, sub = self._collect_servers_for_start()
        if servers is None:
            self.is_running = False
            self.set_toggle("СТАРТ", "#42A5F5", "#64B5F6", True)
            return
        self._servers = servers

        favorites, regular, blocked = self._filter_servers(servers, sub)
        allowed = [(i, srv) for i, srv in enumerate(servers)
                   if srv in favorites or srv in regular]
        if not allowed:
            self.is_running = False
            self.set_status("НЕТ СЕРВЕРОВ ДЛЯ ИИ", "red")
            self.set_toggle("СТАРТ", "#42A5F5", "#64B5F6", True)
            return

        route = "WARP" if self.warp_enabled else "без WARP"
        if self.warp_enabled and not builder.get_warp_settings():
            self.log("[AI] Профиль WARP не импортирован: отключите WARP или импортируйте профиль")
            self.is_running = False
            self.set_status("НУЖЕН ПРОФИЛЬ WARP", "red")
            self.set_toggle("СТАРТ", "#42A5F5", "#64B5F6", True)
            return

        last = self.ai_last_servers.get(str(self.warp_enabled))
        def priority(pair):
            _, srv = pair
            hint = (srv.get("remark") or "").casefold()
            return (builder.server_key(srv) != last,
                    not any(word in hint for word in ("gemini", "гемини", "google ai")),
                    srv not in favorites)
        allowed.sort(key=priority)
        self.log(f"[AI] Проверяем Flow ({route}), серверов: {len(allowed)}. Название Gemini — только подсказка.")
        # WireGuard identifies a peer by its key and learns its latest source
        # endpoint. Concurrent tunnels with one WARP key can steal each other's
        # return traffic. Only plain VPN probes can safely run in parallel.
        batch_size = 1 if self.warp_enabled else 4
        stage1_pass = []
        with ThreadPoolExecutor(max_workers=batch_size) as pool:
            for offset in range(0, len(allowed), batch_size):
                batch = allowed[offset:offset + batch_size]
                self.set_status(f"ИИ: FLOW {offset + 1}–{offset + len(batch)}/{len(allowed)}", "orange")
                checks = list(pool.map(lambda pair: self._ai_route_works(pair[1]), batch))
                for pair, usable in zip(batch, checks):
                    if usable:
                        stage1_pass.append(pair)
                if stage1_pass:
                    break

        winner = None
        if not stage1_pass:
            self.log(f"[AI] Ни один сервер не подтвердил доступ к Flow ({route})")
        elif omni_available():
            # Вторая ступень: живой ответ модели Antigravity через OmniRoute.
            # Синхронно по одному: проверка временно переключает egress OmniRoute
            # на тестовый канал кандидата (см. _ai_e2e_works).
            self.log(f"[AI] E2E-проверка через OmniRoute: кандидатов {len(stage1_pass)}")
            for index, server in stage1_pass:
                name = server.get("remark") or "сервер"
                ok, reason, latency = self._ai_e2e_works(server)
                if ok:
                    self.log(f"[AI] {name}: E2E ok ({reason})")
                    winner = (index, server)
                    break
                self.log(f"[AI] {name}: E2E не прошёл ({reason})")
            if winner is None:
                # OmniRoute может быть нездоров (кулдаун провайдера, ключ) —
                # это не доказательство плохого сервера. Подключаем лучший
                # Flow-кандидат с явным предупреждением.
                index, server = stage1_pass[0]
                winner = (index, server)
                self.log(
                    "[AI] E2E не подтвердил модель, но Flow доступен: "
                    f"подключаю #{index} ({server.get('remark') or 'сервер'})"
                )
        else:
            winner = stage1_pass[0]
            self.log("[AI] OmniRoute недоступен — работает только Flow-проверка")

        if winner is None:
            self.is_running = False
            self.set_status("НЕТ РАБОЧЕГО СЕРВЕРА ДЛЯ ИИ", "red")
            self.set_toggle("СТАРТ", "#42A5F5", "#64B5F6", True)
            return
        index, server = winner
        self.ai_last_servers[str(self.warp_enabled)] = builder.server_key(server)
        self.log(f"[AI] Сервер подтверждён: #{index} ({route})")
        self._start_best_server(server, index, 0)

    def ping_test_proxy(self, port, result_list, index):
        proxies = {
            "http": f"socks5h://127.0.0.1:{port}",
            "https": f"socks5h://127.0.0.1:{port}"
        }
        test_urls = [
            "https://cp.cloudflare.com/generate_204",
            "https://www.google.com/generate_204",
            "https://connectivitycheck.gstatic.com/generate_204",
        ]
        s = requests.Session()
        s.trust_env = False
        timeout_val = min(4.0, max(2.5, self.ping_timeout))
        for url in test_urls:
            start = time.time()
            try:
                res = s.get(
                    url,
                    proxies=proxies,
                    timeout=(2.5, timeout_val)
                )
                if res.status_code == 204:
                    result_list.append((index, time.time() - start))
                    return
            except requests.exceptions.ConnectionError:
                time.sleep(0.05)
            except Exception:
                continue

    def availability_test_proxy(self, port, result_list, index):
        proxies = {
            "http": f"socks5h://127.0.0.1:{port}",
            "https": f"socks5h://127.0.0.1:{port}"
        }
        reachable = 0
        pings = []
        s = requests.Session()
        s.trust_env = False
        for name, url in self.check_sites.items():
            start = time.time()
            try:
                res = s.get(url, proxies=proxies, timeout=(2.5, 4.0))
                expected = (204,) if "generate_204" in url else (200,)
                if res.status_code in expected:
                    reachable += 1
                    pings.append(time.time() - start)
            except Exception:
                pass
        if reachable:
            avg_ping = sum(pings) / len(pings)
            result_list.append((index, reachable, avg_ping))

    def _ai_route_works(self, server):
        """Probe Flow through an isolated copy of the same production route."""
        enabled = getattr(self, "warp_enabled", True)
        if enabled and not builder.get_warp_settings():
            return False
        proc = None
        port_base = None
        session = None
        name = server.get("remark") or "сервер"
        with tempfile.TemporaryDirectory(prefix="gibvpn_flow_") as tmp:
            try:
                # Protect allocation across concurrent plain VPN probes. Do not
                # alter builder globals used by the live connection or TUN.
                with self._ai_probe_lock:
                    port_base = appcore.find_free_local_port_block(preferred=18000)
                    while port_base in self._ai_probe_ports:
                        port_base = appcore.find_free_local_port_block(preferred=port_base + 100)
                    self._ai_probe_ports.add(port_base)
                config_path = os.path.join(tmp, "flow_probe.json")
                builder.generate_final_config(
                    server, use_zapret=getattr(self, "use_zapret", False),
                    block_quic=getattr(self, "block_quic", True),
                    warp_enabled=enabled, config_path=config_path,
                    local_port_base=port_base,
                )
                proc = self._spawn_xray(is_test=True, config_path=config_path)
                if proc.poll() is not None or not appcore.wait_for_local_port(port_base, timeout=3):
                    self.log(f"[AI] {name}: тестовый канал не запустился")
                    return False
                session = requests.Session()
                session.trust_env = False
                proxies = {
                    "http": f"socks5h://127.0.0.1:{port_base}",
                    "https": f"socks5h://127.0.0.1:{port_base}",
                }
                response = session.get(
                    FLOW_URL, proxies=proxies,
                    headers={"User-Agent": "Mozilla/5.0", "Accept-Language": "en-US,en;q=0.9"},
                    timeout=(4, 12 if enabled else 8), allow_redirects=True,
                )
                usable, reason = flow_response_result(response)
                self.log(f"[AI] {name}: {reason}")
                return usable
            except requests.Timeout:
                self.log(f"[AI] {name}: Flow не ответил вовремя")
                return False
            except Exception as exc:
                self.log(f"[AI] {name}: проверка Flow не удалась ({type(exc).__name__})")
                return False
            finally:
                if session:
                    session.close()
                if proc:
                    self._reap_xray(proc)
                if port_base is not None:
                    with self._ai_probe_lock:
                        self._ai_probe_ports.discard(port_base)

    def _ai_e2e_works(self, server):
        """Вторая ступень ИИ-режима: живой ответ модели Antigravity через OmniRoute.

        Временно направляет egress OmniRoute (провайдер antigravity) на
        изолированный тестовый канал кандидата, сбрасывает кулдаун OmniRoute
        и требует repeat успешных ответов модели подряд. Всегда возвращает
        egress OmniRoute к исходному значению — до сноса тестового xray."""
        enabled = getattr(self, "warp_enabled", True)
        if enabled and not builder.get_warp_settings():
            return False, "нет профиля WARP", None
        proc = None
        port_base = None
        prev_proxy = None
        proxy_touched = False
        with tempfile.TemporaryDirectory(prefix="gibvpn_e2e_") as tmp:
            try:
                with self._ai_probe_lock:
                    port_base = appcore.find_free_local_port_block(preferred=18000)
                    while port_base in self._ai_probe_ports:
                        port_base = appcore.find_free_local_port_block(preferred=port_base + 100)
                    self._ai_probe_ports.add(port_base)
                config_path = os.path.join(tmp, "e2e_probe.json")
                builder.generate_final_config(
                    server, use_zapret=getattr(self, "use_zapret", False),
                    block_quic=getattr(self, "block_quic", True),
                    warp_enabled=enabled, config_path=config_path,
                    local_port_base=port_base,
                )
                proc = self._spawn_xray(is_test=True, config_path=config_path)
                if proc.poll() is not None or not appcore.wait_for_local_port(port_base, timeout=3):
                    return False, "тестовый канал не запустился", None
                prev_proxy = omni_set_provider_proxy("127.0.0.1", port_base, "socks5")
                proxy_touched = True
                omni_reset_cooldown()
                ok, reason, latency = omni_e2e_check(repeat=2)
                return ok, reason, latency
            except Exception as exc:
                return False, f"ошибка E2E ({type(exc).__name__})", None
            finally:
                # Сначала вернуть egress OmniRoute, потом убивать тестовый xray.
                # prev_proxy=None — это тоже состояние: прокси был не задан.
                if proxy_touched:
                    try:
                        omni_restore_proxy(prev_proxy)
                        clear_proxy_backup()
                    except Exception:
                        pass
                if proc:
                    self._reap_xray(proc)
                if port_base is not None:
                    with self._ai_probe_lock:
                        self._ai_probe_ports.discard(port_base)

    def _run_fast_tcp_ping(self, servers_with_index, timeout=1.5):
        """Fast parallel TCP connect probe to check reachability and raw RTT in <1s."""
        if not servers_with_index:
            return []
        results = []

        def probe(orig_i, srv):
            host = builder.server_address(srv)
            port = builder.server_port(srv)
            if not host or not port:
                return
            t0 = time.time()
            try:
                s = socket.create_connection((host, int(port)), timeout=timeout)
                s.close()
                rtt = time.time() - t0
                results.append((orig_i, srv, rtt))
            except Exception:
                pass

        max_workers = min(50, max(1, len(servers_with_index)))
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            list(pool.map(lambda p: probe(p[0], p[1]), servers_with_index))

        results.sort(key=lambda x: x[2])
        return results

    def _run_ping_test(self, servers_with_index, kill_existing=True):
        if not servers_with_index:
            return []

        # Pre-sort by fast parallel TCP handshake, then probe in batches so a
        # few DPI-blocked low-RTT nodes never hide working servers behind them.
        if len(servers_with_index) > 12:
            self.log(f"[CORE] Быстрый TCP пинг для {len(servers_with_index)} серверов...")
            tcp_candidates = self._run_fast_tcp_ping(servers_with_index, timeout=1.5)
            if tcp_candidates:
                ordered = [(i, s) for i, s, _ in tcp_candidates]
                self.log(f"[CORE] TCP ответили: {len(ordered)}/{len(servers_with_index)}, проверяю через Xray")
            else:
                self.log("[CORE] TCP handshake не ответил ни на одном сервере, пробуем базовый список...")
                ordered = list(servers_with_index)
        else:
            ordered = list(servers_with_index)

        if kill_existing:
            self.kill_orphaned_xray()

        batch_size = 16
        for start in range(0, len(ordered), batch_size):
            batch = ordered[start:start + batch_size]
            mapped = self._run_ping_batch(batch)
            if mapped:
                return mapped
            if start + batch_size < len(ordered):
                self.log(f"[CORE] Партия {start + 1}–{start + len(batch)} не ответила, проверяю следующую...")
        return []

    def _run_ping_batch(self, servers_with_index):
        test_servers = [srv for _, srv in servers_with_index]
        base_port = 11000 + (getattr(self, "_test_port_offset", 0) % 10) * 200
        self._test_port_offset = getattr(self, "_test_port_offset", 0) + 1
        test_config_path = os.path.join(WORK_DIR, f"test_config_{base_port}.json")
        builder.generate_test_config(
            test_servers, base_port=base_port, config_path=test_config_path
        )

        self.log(f"[CORE] Starting ping test for {len(test_servers)} servers (base_port={base_port})...")
        test_process = self._spawn_xray(is_test=True, config_path=test_config_path)
        results = []
        try:
            appcore.wait_for_local_port(base_port, timeout=4.0)
            if test_process.poll() is not None:
                return []
            max_workers = min(20, max(1, len(servers_with_index)))
            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                futures = [
                    executor.submit(self.ping_test_proxy, base_port + local_i, results, local_i)
                    for local_i, (orig_i, srv) in enumerate(servers_with_index)
                ]
                for f in futures:
                    try:
                        f.result(timeout=self.ping_timeout + 1)
                    except Exception:
                        pass
        finally:
            self._reap_xray(test_process)
            try:
                os.remove(test_config_path)
            except OSError:
                pass
        self.log("[CORE] Ping test xray terminated")

        mapped = []
        for local_i, ping in results:
            if local_i < len(servers_with_index):
                orig_i, _ = servers_with_index[local_i]
                mapped.append((orig_i, ping))
        return mapped

    def _run_availability_test(self, servers_with_index, kill_existing=True):
        if not servers_with_index:
            return []
        test_servers = [srv for _, srv in servers_with_index]
        base_port = 11000 + (getattr(self, "_test_port_offset", 0) % 10) * 200
        self._test_port_offset = getattr(self, "_test_port_offset", 0) + 1
        test_config_path = os.path.join(WORK_DIR, f"test_config_{base_port}.json")
        builder.generate_test_config(
            test_servers, base_port=base_port, config_path=test_config_path
        )

        if kill_existing:
            self.kill_orphaned_xray()

        self.log(f"[CORE] Starting availability test for {len(test_servers)} servers (base_port={base_port})...")
        test_process = self._spawn_xray(is_test=True, config_path=test_config_path)
        results = []
        try:
            appcore.wait_for_local_port(base_port, timeout=4.0)
            if test_process.poll() is not None:
                return []
            max_workers = min(20, max(1, len(servers_with_index)))
            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                futures = [
                    executor.submit(self.availability_test_proxy, base_port + local_i, results, local_i)
                    for local_i, (orig_i, srv) in enumerate(servers_with_index)
                ]
                for f in futures:
                    try:
                        f.result(timeout=14.0)
                    except Exception:
                        pass
        finally:
            self._reap_xray(test_process)
            try:
                os.remove(test_config_path)
            except OSError:
                pass
        self.log("[CORE] Availability test xray terminated")

        mapped = []
        for local_i, reachable, avg_ping in results:
            if local_i < len(servers_with_index):
                orig_i, _ = servers_with_index[local_i]
                mapped.append((orig_i, reachable, avg_ping))
        return mapped

    def _start_best_server(self, best_server, best_index, ping_ms, start_watcher=True, verify_before_tun=False):
        if self.use_tun and not appcore.is_windows_admin():
            self.is_running = False
            self.set_status("TUN REQUIRES ADMIN", "red")
            self.set_toggle("СТАРТ", "#42A5F5", "#64B5F6", True)
            self.show_dialog_signal.emit(
                "warning", "Нужны права администратора",
                "Полный VPN (TUN) создаёт виртуальный сетевой адаптер. "
                "Вернитесь на главный экран и выберите «Полный VPN»: "
                "GibVPN сам запросит права администратора."
            )
            return
        if self.use_tun:
            conflicting_adapters = appcore.find_conflicting_vpn_adapters()
            if conflicting_adapters:
                names = ", ".join(conflicting_adapters)
                self.is_running = False
                self.set_status("ОСТАНОВИТЕ ДРУГОЙ VPN", "red")
                self.set_toggle("СТАРТ", "#42A5F5", "#64B5F6", True)
                self.log(f"[TUN] Конфликт с другим активным VPN: {names}")
                self.show_dialog_signal.emit(
                    "warning", "Одновременно включены два VPN",
                    "Полный VPN не запущен, поэтому маршруты Windows не изменялись.\n\n"
                    f"Сейчас активен другой VPN-адаптер: {names}.\n"
                    "Отключите другое VPN-приложение и нажмите «Старт» снова."
                )
                return
        use_zap = getattr(self, "use_zapret", False)
        self.local_port_base = appcore.find_free_local_port_block()
        builder.configure_local_ports(self.local_port_base)
        appcore.configure_local_proxy_ports(self.local_port_base)
        self.proxy_dict = {
            "http": appcore.LOCAL_HTTP_PROXY_URL,
            "https": appcore.LOCAL_HTTP_PROXY_URL,
        }
        connection_server = builder._pin_server_endpoint(best_server) if self.use_tun else best_server
        tun_server_address = ""
        if self.use_tun:
            try:
                raw_address = builder.server_address(connection_server).strip('[]')
                try:
                    address = ipaddress.ip_address(raw_address)
                except ValueError:
                    # Доменный адрес сервера — резолвим системным DNS (TUN-маршрутам
                    # нужен IP); без этого запуск на таких серверах падал целиком.
                    import socket as _socket
                    infos = _socket.getaddrinfo(raw_address, None, _socket.AF_INET, _socket.SOCK_STREAM)
                    address = ipaddress.ip_address(infos[0][4][0])
            except (ValueError, OSError):
                raise RuntimeError("Не удалось определить адрес VPN-сервера. Проверьте сеть Windows и повторите подключение; маршруты не изменялись.")
            if address.version == 4:
                tun_server_address = str(address)
        finals_split = getattr(self, "finals_split_enabled", False) is True and self.use_tun
        builder.generate_final_config(
            connection_server,
            use_zapret=use_zap,
            block_quic=getattr(self, "block_quic", True),
            resolve_endpoints=False,
            warp_enabled=self.warp_enabled,
            ai_dns=getattr(self, "ai_dns", ""),
            chrome_ai=getattr(self, "chrome_ai", False) is True and not getattr(self, "chrome_warp", False),
            finals_split_enabled=finals_split,
        )

        vpn_host = builder.server_address(best_server)
        if use_zap and getattr(self, "zapret_dir", None):
            stop_zapret_process(self.zapret_process)
            self.zapret_process = start_zapret_process(
                self.zapret_dir,
                getattr(self, "zapret_preset", "general.bat"),
                exclude_ip=vpn_host
            )
            self.log(f"[CORE] Zapret запущен (исключая IP VPN-сервера: {vpn_host})")

        if self.xray_process:
            self._reap_xray(self.xray_process)
            self.xray_process = None
            time.sleep(0.2)

        self.xray_process = self._spawn_xray()
        if self.xray_process.poll() is not None or not appcore.wait_for_local_port(builder.SOCKS_PORT):
            tail = getattr(self.xray_process, "_gib_stderr_tail", [])
            details = f": {tail[-1]}" if tail else ""
            self._reap_xray(self.xray_process)
            self.xray_process = None
            raise RuntimeError(
                f"Xray не открыл собственный локальный порт {builder.SOCKS_PORT}{details}"
            )
        if verify_before_tun and not self._base_proxy_ready():
            raise RuntimeError("Последний VPN-сервер не отвечает; маршруты Windows не изменялись")
        if self.connection_mode == "tun":
            # Defensive cleanup for settings created by builds where proxy and
            # TUN could accidentally be active at the same time.
            if appcore.recover_windows_system_proxy():
                self.log("[SYSTEM] Перед запуском TUN отключён старый прокси GibVPN")
            if appcore.recover_user_environment_proxy():
                self.log("[SYSTEM] Перед запуском TUN убран старый прокси приложений GibVPN")
            if appcore.recover_antigravity_proxy():
                self.log("[SYSTEM] Перед запуском TUN убран отдельный прокси Antigravity")
            try:
                exclusions = [tun_server_address] if tun_server_address else []
                self.tun_process = self._spawn_tun(exclusions, finals_split_enabled=finals_split)
                self.log("[TUN] Полный VPN включён: весь TCP/UDP и DNS идут через VPN")
                if finals_split:
                    self.log("[THE FINALS] Вход через VPN, игровой обмен напрямую")
                forced = builder.read_process_route_matchers("vpn_apps.txt")
                bypass = builder.read_process_route_matchers("direct_apps.txt")
                forced_count = sum(len(items) for items in forced.values())
                bypass_count = sum(len(items) for items in bypass.values())
                self.log(f"[TUN] Правила EXE: через Xray — {forced_count}, в обход — {bypass_count}")
            except Exception:
                self._reap_xray(self.xray_process)
                self.xray_process = None
                raise
        else:
            try:
                # A reconnect must keep the original pre-VPN snapshots. Taking
                # a second snapshot here would save GibVPN's own proxy as the
                # value to restore and could leave Internet broken on exit.
                if self._system_proxy_snapshot is None:
                    self._system_proxy_snapshot = appcore.enable_windows_system_proxy()
                    appcore.save_windows_system_proxy_backup(self._system_proxy_snapshot)
                if self._environment_proxy_snapshot is None:
                    self._environment_proxy_snapshot = appcore.enable_user_environment_proxy()
                    appcore.save_user_environment_proxy_backup(
                        self._environment_proxy_snapshot
                    )
                if appcore.enable_antigravity_proxy():
                    self.log("[SYSTEM] Весь трафик Antigravity направлен через отдельный WARP-канал")
                self.log(f"[SYSTEM] Прокси Windows включён: 127.0.0.1:{builder.HTTP_PORT}")
                self.log("[SYSTEM] Фоновые приложения направлены через локальный VPN-прокси")
            except OSError as exc:
                self.log(f"[SYSTEM] Не удалось включить прокси Windows: {exc}")
        self.is_running = True
        self._active_server = best_server
        self._active_server_index = best_index
        if self.tun_process:
            threading.Thread(
                target=self._watch_tun_process,
                args=(self.tun_process,),
                daemon=True,
            ).start()
        self.log(f"[CORE] Final xray PID: {self.xray_process.pid}")
        self.log(f"[CORE] SOCKS inbound: 127.0.0.1:{builder.SOCKS_PORT}")
        self.log(f"[CORE] HTTP inbound: 127.0.0.1:{builder.HTTP_PORT}")
        if self.use_tun and self.chrome_warp:
            self.log("[Chrome] Автоподбор WARP по региону Google, Gemini и Flow")
            self._chrome_route = ChromeRoute(builder.SOCKS_PORT + 5, self._chrome_candidates,
                                             self._spawn_xray, self.log, self.chrome_selected.emit)
            self._chrome_route.thread.start()
        elif self.use_tun and self.chrome_ai:
            self.log("[TUN] Google Chrome использует маршрут Antigravity")
        if self.ai_dns in builder.AI_DNS:
            self.log(f"[DNS] Домены ИИ через {self.ai_dns} вне VPN (кроме отдельного WARP Chrome)")
        elif self.warp_enabled and builder.get_warp_settings():
            self.log("[ROUTING] ChatGPT/OpenAI -> personal WARP -> selected VPN server")
            self.log("[ROUTING] Antigravity (all processes) -> personal WARP -> selected VPN server")
        else:
            self.log("[ROUTING] ИИ и Antigravity -> выбранный VPN-сервер (WARP выключен или профиль отсутствует)")
        self._conn_name = (best_server.get("remark") or "").strip() or f"Server {best_index}"
        self._conn_ping_ms = ping_ms
        self._connected_at = time.time()
        self.set_status(self._running_status_text(), "green")
        self.log(f"VPN Started Successfully on Server {best_index}.")
        self.last_connection = {
            "server_key": builder.server_key(best_server),
            "mode": self.current_mode, "connection_mode": self.connection_mode,
        }
        self.save_settings()
        self.set_toggle("СТОП", "#1F4E79", "#2A6299", True)

        self._traffic_up = self._traffic_down = 0
        self._traffic_up_speed = self._traffic_down_speed = 0.0
        self._traffic_last = None
        self._start_traffic_poll()

        if start_watcher and getattr(self, "auto_reconnect", False) is True:
            threading.Thread(target=self.auto_reconnect_worker,
                             args=(self.xray_process,), daemon=True).start()
            if getattr(sys, "frozen", False):
                try:
                    self._crash_guard = subprocess.Popen(
                        [sys.executable, "--watch-session", str(os.getpid())],
                        creationflags=subprocess.CREATE_NO_WINDOW)
                except OSError:
                    log_exception("Cannot start session guard")
            self.log("[CORE] Контроль соединения включён")

    def _base_proxy_ready(self):
        # Used for cached starts and ongoing checks through the local proxy.
        # A manual server selection still connects without availability tests.
        with requests.Session() as session:
            session.trust_env = False
            for url in ("https://cp.cloudflare.com/generate_204", "https://connectivitycheck.gstatic.com/generate_204"):
                try:
                    with session.get(url, proxies=self.proxy_dict, timeout=(2.0, 3.0)) as response:
                        if response.status_code == 204:
                            return True
                except requests.RequestException:
                    pass
        return False

    @staticmethod
    def _fmt_bytes(n):
        value = float(n)
        for unit in ("B", "KB", "MB", "GB", "TB"):
            if value < 1024 or unit == "TB":
                return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
            value /= 1024

    def _start_traffic_poll(self):
        if self._traffic_thread and self._traffic_thread.is_alive():
            return
        self._traffic_thread = threading.Thread(target=self._traffic_poll_loop, daemon=True)
        self._traffic_thread.start()

    def _traffic_poll_loop(self):
        failures = 0
        while self.is_running and failures < 5:
            try:
                up, down = self._query_inbound_traffic()
            except Exception:
                up = down = None
            if up is None:
                failures += 1
            else:
                failures = 0
                now = time.time()
                if self._traffic_last:
                    dt = now - self._traffic_last[0]
                    if dt > 0:
                        self._traffic_up_speed = max(0.0, (up - self._traffic_last[1]) / dt)
                        self._traffic_down_speed = max(0.0, (down - self._traffic_last[2]) / dt)
                self._traffic_last = (now, up, down)
                self._traffic_up, self._traffic_down = up, down
                if self.is_running and self._connected_at:
                    self.set_status(self._running_status_text(), "green")
            time.sleep(5)
        if failures:
            self.log("[CORE] Traffic stats polling stopped (API unavailable)")

    def _query_inbound_traffic(self):
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        xray_exe = os.path.join(WORK_DIR, "xray.exe")
        if not os.path.exists(xray_exe):
            xray_exe = "xray.exe"
        out = subprocess.run(
            [xray_exe, "api", "statsquery",
             "-server", f"127.0.0.1:{builder.XRAY_API_PORT}",
             "-pattern", "inbound>>>"],
            capture_output=True, text=True, timeout=5,
            startupinfo=startupinfo,
        )
        if out.returncode != 0:
            return None, None
        try:
            stats = json.loads(out.stdout or "{}").get("stat", [])
        except ValueError:
            return None, None
        up = down = 0
        for stat in stats:
            parts = str(stat.get("name", "")).split(">>>")
            if len(parts) >= 4 and parts[0] == "inbound" and parts[1] != "api-in":
                val = int(stat.get("value", 0) or 0)
                if parts[3] == "uplink":
                    up += val
                elif parts[3] == "downlink":
                    down += val
        return up, down

    def stop_vpn(self, recovering=False):
        self.is_running = False
        route, self._chrome_route = self._chrome_route, None
        if route is not None:
            route.close()
        guard, self._crash_guard = self._crash_guard, None
        if guard is not None:
            terminate_process(guard)
        if not recovering:
            self._recovery_times.clear()
        if self._background_thread and self._background_thread.is_alive():
            try:
                self._background_thread.join(timeout=2)
            except Exception:
                pass
            self._background_thread = None
        if self.tun_process:
            try:
                self.tun_process.terminate()
                self.tun_process.wait(timeout=3)
            except Exception:
                try:
                    self.tun_process.kill()
                except Exception:
                    pass
            self.tun_process = None
            self.log("[TUN] Виртуальный VPN-адаптер остановлен")
        if self.xray_process:
            self._reap_xray(self.xray_process)
            self.xray_process = None
        if self._system_proxy_snapshot is not None:
            try:
                appcore.restore_windows_system_proxy(self._system_proxy_snapshot)
                appcore.clear_windows_system_proxy_backup()
                self.log("[SYSTEM] Восстановлены прежние настройки прокси Windows")
            except OSError as exc:
                self.log(f"[SYSTEM] Не удалось восстановить прокси Windows: {exc}")
            finally:
                self._system_proxy_snapshot = None
        else:
            if appcore.disable_windows_system_proxy_if_ours():
                self.log("[SYSTEM] Отключён системный прокси GibVPN")
        if self._environment_proxy_snapshot is not None:
            try:
                appcore.restore_user_environment_proxy(
                    self._environment_proxy_snapshot
                )
                appcore.clear_user_environment_proxy_backup()
                self.log("[SYSTEM] Восстановлены прежние настройки прокси приложений")
            except OSError as exc:
                self.log(f"[SYSTEM] Не удалось восстановить прокси приложений: {exc}")
            finally:
                self._environment_proxy_snapshot = None
        else:
            if appcore.disable_user_environment_proxy_if_ours():
                self.log("[SYSTEM] Убран прокси приложений GibVPN")
        if appcore.recover_antigravity_proxy():
            self.log("[SYSTEM] Восстановлены прежние настройки Antigravity")
        else:
            appcore.disable_antigravity_proxy_if_ours()
        if self.zapret_process or self.use_zapret:
            stop_zapret_process(self.zapret_process)
            self.zapret_process = None
            self.log("[CORE] Zapret (winws.exe) остановлен")
        self._connected_at = None
        self._conn_name = None
        self._traffic_up = self._traffic_down = 0
        self._traffic_up_speed = self._traffic_down_speed = 0.0
        self._traffic_last = None
        self.set_status("STOPPED", "gray")
        self.log("[CORE] Остановка для восстановления" if recovering else "VPN Stopped by user.")
        self.set_toggle("СТАРТ", "#42A5F5", "#64B5F6", True)

    def _restart_vpn_from_watcher(self, proc, reason):
        # A queued event can arrive after Stop or a manual server switch.
        if (not self.is_running or self._force_quit or proc is None or
                (proc is not self.xray_process and proc is not self.tun_process)):
            return
        worker = getattr(self, "_worker", None)
        if worker and worker.isRunning():
            QTimer.singleShot(500, lambda: self._restart_vpn_from_watcher(proc, reason))
            return
        now = time.monotonic()
        self._recovery_times = [t for t in self._recovery_times if now - t < 300]
        self.log(f"[CORE] ERROR: {reason}")
        self.stop_vpn(recovering=True)
        if not self.auto_reconnect or len(self._recovery_times) >= 3:
            self.set_status("VPN остановлен", "red")
            self.show_dialog_signal.emit("warning", "VPN остановлен", reason)
            return
        self._recovery_times.append(now)
        if self._tray:
            self._tray.showMessage("GibVPN", reason + ". Переподключаю VPN")
        self.log("[CORE] Переподключение после обрыва")
        self._start_current_mode(resume_last=False)
        self._worker.finished.connect(self._report_recovery)

    def _report_recovery(self):
        ok = self.is_running and self.xray_process is not None and self.xray_process.poll() is None
        message = "VPN запущен повторно" if ok else "Переподключение не удалось"
        self.log("[CORE] " + message)
        if self._tray:
            self._tray.showMessage("GibVPN", message)

    def auto_reconnect_worker(self, proc):
        failures = 0
        next_probe = time.monotonic() + 20
        while self.is_running and self.xray_process is proc:
            try:
                code = proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                if time.monotonic() < next_probe:
                    continue
                ready = self._base_proxy_ready()
                next_probe = time.monotonic() + 20
                if not self.is_running or self.xray_process is not proc:
                    return
                failures = 0 if ready else failures + 1
                if failures:
                    self.log(f"[CORE] Оба теста связи не прошли ({failures}/3)")
                if failures < 3:
                    continue
                reason = "Три проверки связи через VPN подряд не прошли"
            else:
                reason = f"Xray остановлен (код {code})"
            self.reconnect_signal.emit(proc, reason)
            return

    def on_ping_clicked(self):
        if not self.is_running:
            self.log("VPN не запущен. Пинг через прокси невозможен.")
            return
        self.log("Проверка пинга до выбранных сервисов...")
        for name, url in self.check_sites.items():
            threading.Thread(target=self._ping_worker, args=(name, url), daemon=True).start()

    def on_gpt_check_clicked(self):
        """Run a small authenticated-endpoint reachability check through Xray.

        A 401/403 response still proves that the OpenAI edge was reached: it is
        preferable to treating it as a network failure and switching servers.
        """
        if not self.is_running:
            self.log("GPT: VPN не запущен — проверка невозможна.")
            return
        self.log("GPT: проверяю ChatGPT и OpenAI через VPN...")
        for name, url in self.gpt_check_urls.items():
            threading.Thread(target=self._gpt_check_worker, args=(name, url), daemon=True).start()

    def _gpt_check_worker(self, name, url):
        started = time.time()
        session = requests.Session()
        session.trust_env = False
        try:
            response = session.get(
                url, proxies=self.proxy_dict, timeout=(3.0, 12.0),
                allow_redirects=True,
                headers={"User-Agent": "GibVPN/3.0"},
            )
            elapsed = int((time.time() - started) * 1000)
            if response.status_code in (200, 204, 401, 403):
                self.log(f"GPT: {name} доступен через WARP ({response.status_code}, {elapsed}ms)")
            else:
                self.log(f"GPT: {name} ответил HTTP {response.status_code} ({elapsed}ms)")
        except requests.RequestException as exc:
            self.log(f"GPT: {name} недоступен через VPN ({type(exc).__name__})")

    def _ping_worker(self, name, url):
        start_time = time.time()
        try:
            res = requests.get(url, proxies=self.proxy_dict, timeout=5)
            elapsed = int((time.time() - start_time) * 1000)
            if res.status_code in (200, 204):
                msg = f"{name}: OK ({elapsed}ms)"
            else:
                msg = f"{name}: HTTP {res.status_code}"
        except Exception:
            msg = f"{name}: Failed"
        self.log(msg)



    def resizeEvent(self, event):
        super().resizeEvent(event)
        w, h = self.width(), self.height()
        margin = 16
        gap = 10

        # Calculate responsive width for log panel (between 300px and 400px)
        log_w = min(400, max(300, int(w * 0.35)))
        link_w = 180
        status_frame_h = 88
        toggle_w = min(320, max(220, w - log_w - link_w - 60))
        toggle_h = 38
        bottom_panel_h = 84
        connection_mode_w = min(390, max(330, toggle_w))

        logs_left = w - margin - log_w
        self.logs_panel.setGeometry(logs_left, margin, log_w, h - 2 * margin - status_frame_h - 10)
        self.status_frame.setGeometry(logs_left, h - margin - status_frame_h, log_w, status_frame_h)

        self.left_panel.setGeometry(margin, margin, link_w, h - 2 * margin - bottom_panel_h - gap)
        
        # Align bottom_panel to start at the exact same left margin as left_panel (WARP domains, etc.)
        bottom_left = margin
        bottom_w = logs_left - bottom_left - gap
        self.bottom_panel.setGeometry(bottom_left, h - margin - bottom_panel_h, max(200, bottom_w), bottom_panel_h)
        # All controls must fit even at the minimum window width.
        mode_size = min(72, max(48, (bottom_w - 185 - 36) // 4))
        for button in (self.btn_min, self.btn_max, self.btn_speed, self.btn_auto):
            button.setFixedSize(mode_size, mode_size)

        toggle_x = (margin + link_w + logs_left - toggle_w) // 2
        self.btn_toggle.setGeometry(toggle_x, margin + 4, toggle_w, toggle_h)
        self.connection_mode_panel.setGeometry(
            toggle_x,
            margin + toggle_h + 12,
            connection_mode_w,
            44,
        )

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
        w, h = self.width(), self.height()

        if self.bottom_image_path and os.path.exists(self.bottom_image_path):
            pix = QPixmap(self.bottom_image_path)
            if not pix.isNull():
                if self.bottom_crop > 0:
                    visible_h = max(1, pix.height() - self.bottom_crop)
                    pix = pix.copy(0, 0, pix.width(), visible_h)
                scaled = pix.scaledToHeight(h, Qt.TransformationMode.SmoothTransformation)
                x = (w - scaled.width()) // 2 + self.bottom_offset_x
                y = self.bottom_offset_y
                painter.drawPixmap(x, y, scaled)
        else:
            painter.fillRect(0, 0, w, h, QColor(70, 75, 90))

        painter.fillRect(0, 0, w, h, self.overlay_color)

        if self.top_image_path and os.path.exists(self.top_image_path):
            pix = QPixmap(self.top_image_path)
            if not pix.isNull():
                if self.top_crop > 0:
                    visible_h = max(1, pix.height() - self.top_crop)
                    pix = pix.copy(0, 0, pix.width(), visible_h)
                target_h = int(h * 0.95)
                scaled = pix.scaledToHeight(target_h, Qt.TransformationMode.SmoothTransformation)
                x = w // 2 - scaled.width() // 2 - 60 + self.top_offset_x
                y = h - scaled.height() + self.top_offset_y
                painter.drawPixmap(x, y, scaled)

        painter.end()

    def open_settings(self):
        if not hasattr(self, "_settings_dlg") or self._settings_dlg is None or not self._settings_dlg.isVisible():
            self._settings_dlg = SettingsDialog(self)
            main_geo = self.geometry()
            screen = QApplication.primaryScreen()
            avail_w = screen.availableGeometry().width() if screen else 1920
            target_x = main_geo.x() + main_geo.width() + 10
            if target_x + 540 > avail_w:
                target_x = max(20, main_geo.x() - 550)
            self._settings_dlg.move(target_x, main_geo.y())
            self._settings_dlg.show()
        else:
            self._settings_dlg.raise_()
            self._settings_dlg.activateWindow()

    def open_text_file(self, link):
        from dialogs import ConfigTextEditorDialog
        dlg = ConfigTextEditorDialog(self, link)
        dlg.exec()
        self.log(f"Открыт встроенный редактор для {link}")

    def reload_application_routes(self):
        """Apply edited EXE route lists without requiring a manual restart."""
        if not self.is_running:
            return
        self.log("[ROUTING] Применение новых правил EXE...")
        self.stop_vpn()
        QTimer.singleShot(200, self._start_current_mode)



    def open_subscriptions_dialog(self):
        dlg = SubscriptionManagerDialog(self, self)
        dlg.exec()
        self.log(f"[SUBS] Текущая подписка: {self._active_subscription_info()}")

    def open_ping_sites_dialog(self):
        dlg = PingSitesDialog(self)
        dlg.exec()

    def open_servers_dialog(self):
        dlg = ServerListDialog(self)
        dlg.exec()

    def update_subscription(self, url, sub=None):
        if not url:
            msg = "URL подписки не задан"
            self.log(msg)
            return False, msg
        if sub is None:
            sub = self._active_subscription()
        if sub is None:
            msg = "Нет активной подписки для обновления"
            self.log(msg)
            return False, msg
        output_file = self._subscription_file(sub)
        try:
            self.log(f"Обновление подписки: {url}")
            ok, details = builder.save_decoded_subscription(url, output_file)
            if not ok:
                if os.path.exists(output_file):
                    details += "\nСтарая копия списка серверов сохранена и будет использоваться."
                self.log(f"Ошибка загрузки подписки: {details}")
                return False, details
            sub["url"] = url
            sub["updated_at"] = time.time()
            self.save_settings()
            servers = self._load_servers_for_subscription(sub)
            self.log(f"Подписка обновлена: {details}, всего серверов: {len(servers)}")
            if not servers:
                warning = "Ссылки получены, но ни один сервер не распарсен — проверьте формат подписки"
                self.log(f"WARNING: {warning}")
                return True, warning
            return True, f"Обновлено, серверов: {len(servers)}"
        except Exception as e:
            log_exception("update_subscription failed")
            self.log(f"Ошибка обновления подписки: {e}")
            return False, str(e)

    def _autostart_key(self):
        return r"Software\Microsoft\Windows\CurrentVersion\Run"

    def is_autostart_enabled(self):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self._autostart_key(), 0, winreg.KEY_READ) as key:
                value, _ = winreg.QueryValueEx(key, "GibVPN")
                return bool(value)
        except FileNotFoundError:
            return False
        except Exception:
            return False

    def sync_autostart_path(self):
        """Ensure autostart registry entry points to the currently running executable."""
        if not getattr(sys, "frozen", False):
            return
        cur_exe = os.path.abspath(sys.executable)
        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER, self._autostart_key(), 0, winreg.KEY_READ
            ) as key:
                val, _ = winreg.QueryValueEx(key, "GibVPN")
            current_target = str(val or "").strip().strip('"')
            if current_target and os.path.abspath(current_target).lower() != cur_exe.lower():
                with winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER, self._autostart_key(), 0, winreg.KEY_WRITE
                ) as key:
                    winreg.SetValueEx(key, "GibVPN", 0, winreg.REG_SZ, f'"{cur_exe}"')
                self.log(f"[AUTOSTART] Путь автозапуска обновлён на актуальный: {cur_exe}")
        except Exception:
            pass

    def set_autostart(self, enabled):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self._autostart_key(), 0, winreg.KEY_WRITE) as key:
                if enabled:
                    exe_path = sys.executable
                    winreg.SetValueEx(key, "GibVPN", 0, winreg.REG_SZ, f'"{exe_path}"')
                else:
                    try:
                        winreg.DeleteValue(key, "GibVPN")
                    except FileNotFoundError:
                        pass
            self.log(f"Автозапуск Windows {'включён' if enabled else 'выключён'}")
            return True
        except Exception as e:
            log_exception("set_autostart failed")
            self.log(f"Ошибка изменения автозапуска: {e}")
            return False

    def _subscription_file(self, sub):
        if not sub:
            return os.path.join(WORK_DIR, "decoded_sub.txt")
        name = sub.get("name", "sub")
        safe_name = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in name)
        idx = self.subscriptions.index(sub) if sub in self.subscriptions else 0
        return os.path.join(WORK_DIR, f"decoded_sub_{safe_name}_{idx}.txt")

    def _active_subscription(self):
        if not self.subscriptions:
            return None
        if self.active_subscription_index == -1:
            merged_states = {}
            merged_pings = {}
            merged_speeds = {}
            for sub in self.subscriptions:
                merged_states.update(sub.get("states", {}))
                merged_pings.update(sub.get("pings", {}))
                merged_speeds.update(sub.get("speeds", {}))
            return {
                "name": "★ Все подписки (Объединённый список)",
                "url": "",
                "active": True,
                "states": merged_states,
                "pings": merged_pings,
                "speeds": merged_speeds,
                "is_combined": True
            }
        if 0 <= self.active_subscription_index < len(self.subscriptions):
            return self.subscriptions[self.active_subscription_index]
        self.active_subscription_index = 0
        return self.subscriptions[0]

    def _load_servers_for_subscription(self, sub):
        sub_file = self._subscription_file(sub)
        if not os.path.exists(sub_file):
            return []
        return builder.get_parsed_servers(sub_file)

    def _server_state(self, sub, server_key):
        if not sub:
            return "unused"
        return sub.get("states", {}).get(server_key, "unused")

    def _set_server_state(self, sub, server_key, state):
        if self.active_subscription_index == -1:
            for s in self.subscriptions:
                states = s.setdefault("states", {})
                if state == "unused":
                    states.pop(server_key, None)
                else:
                    states[server_key] = state
            return

        if not sub:
            return
        states = sub.setdefault("states", {})
        if state == "unused":
            states.pop(server_key, None)
        else:
            states[server_key] = state

    def _filter_servers(self, servers, sub):
        states = (sub or {}).get("states", {})
        favorites, regular, blocked = [], [], []
        for srv in servers:
            key = builder.server_key(srv)
            state = states.get(key, "unused")
            if state == "favorite":
                favorites.append(srv)
            elif state == "blocked":
                blocked.append(srv)
            else:
                regular.append(srv)
        return favorites, regular, blocked

    def _get_custom_servers(self):
        servers = []
        for i, link in enumerate(self.custom_links):
            try:
                srv = builder.parse_link(link, f"custom-{i}")
            except Exception:
                srv = None
            if srv:
                servers.append(srv)
        return servers

    def add_custom_link(self, link):
        link = (link or "").strip()
        if not link:
            return False, "Пустая ссылка"
        try:
            srv = builder.parse_link(link, "custom-probe")
        except Exception:
            srv = None
        if srv is None:
            return False, "Ссылка не распознана (поддерживаются vless://, vmess://, trojan://, ss://)"
        key = builder.server_key(srv)
        for existing in self._get_custom_servers():
            if builder.server_key(existing) == key:
                return False, "Такой сервер уже есть в списке"
        self.custom_links.append(link)
        self.save_settings()
        self.log(f"Добавлен свой сервер: {builder.server_key(srv)}")
        return True, f"Сервер успешно добавлен!\n[{srv.get('protocol', '').upper()}] {builder.server_key(srv)}"

    def remove_custom_links_by_indices(self, indices):
        indices_set = set(indices)
        kept = []
        removed = 0
        keys = set()
        for i, link in enumerate(self.custom_links):
            if i in indices_set:
                removed += 1
                try:
                    srv = builder.parse_link(link, "probe")
                    if srv:
                        keys.add(builder.server_key(srv))
                except Exception:
                    pass
            else:
                kept.append(link)
        if removed:
            self.custom_links = kept
            self.save_settings()
            self.log(f"Удалено своих серверов: {removed}")
        return removed

    def remove_custom_servers(self, keys):
        if not keys:
            return 0
        kept = []
        removed = 0
        for link in self.custom_links:
            try:
                srv = builder.parse_link(link, "probe")
                if srv and builder.server_key(srv) in keys:
                    removed += 1
                    continue
            except Exception:
                pass
            kept.append(link)
        if removed:
            self.custom_links = kept
            self.save_settings()
            self.log(f"Удалено своих серверов: {removed}")
        return removed

    def _collect_servers_for_start(self):
        sub = self._active_subscription()
        custom = self._get_custom_servers()
        servers = []
        if self.active_subscription_index == -1:
            for s in self.subscriptions:
                sub_file = self._subscription_file(s)
                if os.path.exists(sub_file):
                    servers.extend(self._load_servers_for_subscription(s))
        elif sub is not None:
            sub_file = self._subscription_file(sub)
            if os.path.exists(sub_file):
                servers = self._load_servers_for_subscription(sub)
        servers += custom
        if not servers:
            self.set_status("Error: No valid servers found", "red")
            self.log("ERROR: No valid servers parsed!")
            return None, sub
        return servers, sub

    def _active_subscription_info(self):
        sub = self._active_subscription()
        if not sub:
            return "Нет активной подписки"
        if self.active_subscription_index == -1:
            total_count = sum(len(self._load_servers_for_subscription(s)) for s in self.subscriptions) + len(self._get_custom_servers())
            return f"★ Все подписки ({total_count} серверов)"
        count = len(self._load_servers_for_subscription(sub))
        return f"{sub.get('name', 'Без имени')} ({count} серверов)"

    def _zapret_btn_style(self, active=False):
        if active:
            bg = "#00C7BE"
            fg = "#000000"
            border = "2px solid #34C759"
            hover = "#00B3AB"
        else:
            bg = "rgba(0, 0, 0, 95)"
            fg = "#8E8E93"
            border = "1px solid rgba(255, 255, 255, 30)"
            hover = "rgba(0, 0, 0, 120)"
        return f"""
            QPushButton {{
                background-color: {bg};
                border: {border};
                border-radius: 22px;
                font-size: 13px;
                font-weight: bold;
                color: {fg};
                text-align: center;
                padding: 0;
            }}
            QPushButton:hover {{ background-color: {hover}; }}
        """

    def _round_btn_style(self, selected=False):
        if selected:
            bg = "white"
            fg = "#0A84FF"
            hover = "#F0F0F5"
            pressed = "#E2E2E8"
        else:
            bg = "rgba(0, 0, 0, 95)"
            fg = "white"
            hover = "rgba(0, 0, 0, 120)"
            pressed = "rgba(0, 0, 0, 145)"
        return f"""
            QPushButton {{
                background-color: {bg};
                border: 1px solid rgba(0, 0, 0, 45);
                border-radius: 22px;
                font-size: 14px;
                font-weight: bold;
                color: {fg};
                text-align: center;
                padding: 0;
            }}
            QPushButton:hover {{ background-color: {hover}; }}
            QPushButton:pressed {{ background-color: {pressed}; }}
            QPushButton:disabled {{ background-color: rgba(200,200,200,150); color: #666; }}
        """

    def _pill_btn_style(self, accent=""):
        if accent:
            bg = accent
            fg = self._contrast_text(accent)
        else:
            bg = "rgba(255, 255, 255, 235)"
            fg = "#1a1a1a"
        return f"""
            QPushButton {{
                background-color: {bg};
                border: 1px solid rgba(0, 0, 0, 40);
                border-radius: 14px;
                font-size: 14px;
                font-weight: bold;
                color: {fg};
                text-align: center;
                padding: 0;
            }}
            QPushButton:hover {{ background-color: white; color: #1a1a1a; }}
            QPushButton:pressed {{ background-color: #eeeeee; }}
            QPushButton:disabled {{ background-color: rgba(200,200,200,150); color: #666; }}
        """

    def load_settings(self):
        if not hasattr(self, "settings_file") or not self.settings_file:
            appdata_dir = os.path.join(os.environ.get("APPDATA", WORK_DIR), "GibVPN")
            os.makedirs(appdata_dir, exist_ok=True)
            default_path = os.path.join(appdata_dir, "app_settings.json")
            legacy_path = os.path.join(WORK_DIR, "app_settings.json")
            if not os.path.exists(default_path) and os.path.exists(legacy_path):
                try:
                    shutil.copy2(legacy_path, default_path)
                except Exception:
                    pass
            self.settings_file = default_path

        if os.path.exists(self.settings_file):
            try:
                with open(self.settings_file, "r", encoding="utf-8") as f:
                    data = json.load(f)

                self.current_mode = data.get("current_mode", "min")
                self.warp_enabled = bool(data.get("warp_enabled", True))
                self.chrome_warp = data.get("chrome_warp") is True
                self.chrome_ai = data.get("chrome_ai") is True
                self.ai_dns = data.get("ai_dns", "")
                if self.ai_dns not in builder.AI_DNS:
                    self.ai_dns = ""
                self.finals_split_enabled = bool(data.get("finals_split_enabled", False))
                self.manual_server = data.get("manual_server")
                self.last_connection = data.get("last_connection", {})
                if not isinstance(self.last_connection, dict):
                    self.last_connection = {}
                if not isinstance(self.manual_server, dict) or "protocol" not in self.manual_server:
                    self.manual_server = None
                self.ai_last_servers = data.get("ai_last_servers", {})
                if not isinstance(self.ai_last_servers, dict):
                    self.ai_last_servers = {}
                self._update_warp_button()
                self.sub_auto_update_hours = data.get("sub_auto_update_hours", 24)
                self.block_quic = data.get("block_quic", True)
                stored_connection_mode = data.get("connection_mode")
                if stored_connection_mode not in ("proxy", "tun"):
                    # Old builds stored two unrelated booleans.  TUN wins when
                    # both were checked because it is the explicit full-VPN
                    # request; either way the resulting state is exclusive.
                    stored_connection_mode = (
                        "tun" if data.get("use_tun", False) else "proxy"
                    )
                legacy_conflict = bool(
                    data.get("use_tun", False)
                    and data.get("use_system_proxy", False)
                )
                self._apply_connection_mode(stored_connection_mode)

                self.use_zapret = data.get("use_zapret", False)
                self.zapret_dir = data.get("zapret_dir", self.zapret_dir)
                self.zapret_preset = data.get("zapret_preset", "general.bat")

                self.ping_timeout = data.get("ping_timeout", 5.0)
                self.ping_attempts = data.get("ping_attempts", 3)

                color_val = data.get("overlay_color")
                if color_val:
                    if isinstance(color_val, list) and len(color_val) == 4:
                        self.overlay_color = QColor(*color_val)
                    elif isinstance(color_val, str) and color_val.startswith("#"):
                        c = QColor(color_val)
                        alpha = data.get("overlay_alpha", 120)
                        if isinstance(alpha, int):
                            c.setAlpha(alpha)
                        self.overlay_color = c

                self.bottom_image_path = data.get("bottom_image_path")
                self.top_image_path = data.get("top_image_path")
                self.bottom_crop = data.get("bottom_crop", 0)
                self.top_crop = data.get("top_crop", 0)
                self.bottom_offset_x = data.get("bottom_offset_x", 0)
                self.bottom_offset_y = data.get("bottom_offset_y", 0)
                self.top_offset_x = data.get("top_offset_x", 0)
                self.top_offset_y = data.get("top_offset_y", 0)

                w = data.get("window_width")
                h = data.get("window_height")
                if isinstance(w, int) and isinstance(h, int) and w >= 400 and h >= 300:
                    self.resize(w, h)

                self.custom_links = data.get("custom_links", [])

                self.check_sites, repaired_sites = normalize_check_sites(
                    data.get("check_sites", self.check_sites)
                )

                subs = data.get("subscriptions", [])
                if subs:
                    self.subscriptions = subs
                    self.active_subscription_index = data.get("active_subscription_index", 0)

                # If autostart is registered in Windows, ensure autostart_enabled reflects it
                # and points to the running executable.
                registry_autostart = self.is_autostart_enabled()
                if registry_autostart:
                    self.autostart_enabled = True
                    if getattr(sys, "frozen", False):
                        self.set_autostart(True)
                else:
                    self.autostart_enabled = bool(data.get("autostart_enabled", False))
                    if self.autostart_enabled and getattr(sys, "frozen", False):
                        self.set_autostart(True)

                self.log(f"Настройки успешно загружены из {self.settings_file}")
                if (legacy_conflict or repaired_sites or
                        data.get("connection_mode") != stored_connection_mode):
                    self.save_settings()
                    if repaired_sites:
                        self.log("[SYSTEM] Восстановлен стандартный список сайтов для проверки")
                    if legacy_conflict or data.get("connection_mode") != stored_connection_mode:
                        self.log("[SYSTEM] Старые настройки подключения приведены к одному режиму")
            except Exception as e:
                log_exception("load_settings failed")
                self.log(f"Ошибка загрузки настроек: {e}")

    def save_settings(self):
        settings_file = getattr(self, "settings_file", None)
        if not settings_file:
            appdata_dir = os.path.join(os.environ.get("APPDATA", WORK_DIR), "GibVPN")
            os.makedirs(appdata_dir, exist_ok=True)
            settings_file = os.path.join(appdata_dir, "app_settings.json")
            self.settings_file = settings_file

        data = {
            "current_mode": self.current_mode,
            "warp_enabled": self.warp_enabled,
            "chrome_warp": self.chrome_warp,
            "chrome_ai": self.chrome_ai,
            "ai_dns": self.ai_dns,
            "finals_split_enabled": self.finals_split_enabled,
            "manual_server": self.manual_server,
            "last_connection": self.last_connection,
            "ai_last_servers": self.ai_last_servers,
            "autostart_enabled": self.autostart_enabled,
            "sub_auto_update_hours": self.sub_auto_update_hours,
            "block_quic": self.block_quic,
            "connection_mode": self.connection_mode,
            "use_system_proxy": self.connection_mode == "proxy",
            "use_tun": self.connection_mode == "tun",
            "use_zapret": getattr(self, "use_zapret", False),
            "zapret_dir": getattr(self, "zapret_dir", ""),
            "zapret_preset": getattr(self, "zapret_preset", "general.bat"),
            "ping_timeout": self.ping_timeout,
            "ping_attempts": self.ping_attempts,
            "overlay_color": [
                self.overlay_color.red(),
                self.overlay_color.green(),
                self.overlay_color.blue(),
                self.overlay_color.alpha()
            ],
            "bottom_image_path": self.bottom_image_path,
            "top_image_path": self.top_image_path,
            "bottom_crop": self.bottom_crop,
            "top_crop": self.top_crop,
            "bottom_offset_x": self.bottom_offset_x,
            "bottom_offset_y": self.bottom_offset_y,
            "top_offset_x": self.top_offset_x,
            "top_offset_y": self.top_offset_y,
            "window_width": self.width(),
            "window_height": self.height(),
            "custom_links": self.custom_links,
            "check_sites": self.check_sites,
            "subscriptions": self.subscriptions,
            "active_subscription_index": self.active_subscription_index
        }
        try:
            settings_dir = os.path.dirname(os.path.abspath(settings_file))
            tmp_fd, tmp_path = tempfile.mkstemp(dir=settings_dir, prefix="settings_", suffix=".tmp")
            with open(tmp_fd, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
            os.replace(tmp_path, settings_file)
        except Exception as e:
            if 'tmp_path' in locals() and os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except Exception:
                    pass
            log_exception("save_settings failed")
            self.log(f"Ошибка сохранения настроек: {e}")

    def reset_settings(self):
        self.overlay_color = QColor(173, 216, 230, 120)
        self.bottom_image_path = None
        self.top_image_path = None
        self.bottom_crop = 0
        self.top_crop = 0
        self.bottom_offset_x = 0
        self.bottom_offset_y = 0
        self.top_offset_x = 0
        self.top_offset_y = 0

        self.save_settings()
        self.central.update()
        self.log("Настройки графики сброшены к по умолчанию!")

    def export_full_backup(self):
        return {
            "version": "3.0",
            "exported_at": time.time(),
            "settings": {
                "current_mode": self.current_mode,
                "warp_enabled": self.warp_enabled,
                "chrome_warp": self.chrome_warp,
                "chrome_ai": self.chrome_ai,
                "ai_dns": self.ai_dns,
                "finals_split_enabled": self.finals_split_enabled,
                "manual_server": self.manual_server,
                "autostart_enabled": self.autostart_enabled,
                "sub_auto_update_hours": self.sub_auto_update_hours,
                "block_quic": self.block_quic,
                "connection_mode": self.connection_mode,
                "use_zapret": getattr(self, "use_zapret", False),
                "zapret_dir": getattr(self, "zapret_dir", ""),
                "zapret_preset": getattr(self, "zapret_preset", "general.bat"),
                "ping_timeout": self.ping_timeout,
                "ping_attempts": self.ping_attempts,
                "overlay_color": [
                    self.overlay_color.red(),
                    self.overlay_color.green(),
                    self.overlay_color.blue(),
                    self.overlay_color.alpha()
                ],
                "bottom_image_path": self.bottom_image_path,
                "top_image_path": self.top_image_path,
                "bottom_crop": self.bottom_crop,
                "top_crop": self.top_crop,
                "bottom_offset_x": self.bottom_offset_x,
                "bottom_offset_y": self.bottom_offset_y,
                "top_offset_x": self.top_offset_x,
                "top_offset_y": self.top_offset_y,
                "check_sites": self.check_sites,
                "custom_links": self.custom_links,
            },
            "subscriptions": self.subscriptions,
            "active_subscription_index": self.active_subscription_index,
            "direct_domains": builder.read_text_file(self.exc_file),
            "warp_domains": builder.read_text_file(self.warp_file),
            "direct_apps": builder.read_text_file(getattr(self, "apps_file", os.path.join(WORK_DIR, "direct_apps.txt"))),
            "vpn_apps": builder.read_text_file(getattr(self, "vpn_apps_file", os.path.join(WORK_DIR, "vpn_apps.txt"))),
        }

    def import_full_backup(self, data):
        if not isinstance(data, dict):
            return False, "Неверный формат резервной копии"

        st = data.get("settings", {})
        if isinstance(st, dict):
            self.current_mode = st.get("current_mode", self.current_mode)
            self.warp_enabled = bool(st.get("warp_enabled", self.warp_enabled))
            self.chrome_warp = st.get("chrome_warp", self.chrome_warp) is True
            self.chrome_ai = st.get("chrome_ai", self.chrome_ai) is True
            self.ai_dns = st.get("ai_dns", self.ai_dns)
            self.finals_split_enabled = bool(st.get("finals_split_enabled", self.finals_split_enabled))
            manual = st.get("manual_server")
            self.manual_server = manual if isinstance(manual, dict) and "protocol" in manual else None
            self._update_warp_button()
            self.autostart_enabled = st.get("autostart_enabled", self.autostart_enabled)
            self.sub_auto_update_hours = st.get("sub_auto_update_hours", self.sub_auto_update_hours)
            self.block_quic = st.get("block_quic", self.block_quic)
            backup_connection_mode = st.get("connection_mode")
            if backup_connection_mode not in ("proxy", "tun"):
                backup_connection_mode = (
                    "tun" if st.get("use_tun", False) else self.connection_mode
                )
            self._apply_connection_mode(backup_connection_mode)
            self.use_zapret = st.get("use_zapret", getattr(self, "use_zapret", False))
            self.zapret_dir = st.get("zapret_dir", getattr(self, "zapret_dir", ""))
            self.zapret_preset = st.get("zapret_preset", getattr(self, "zapret_preset", "general.bat"))
            self.ping_timeout = st.get("ping_timeout", self.ping_timeout)
            self.ping_attempts = st.get("ping_attempts", self.ping_attempts)

            color_rgba = st.get("overlay_color")
            if color_rgba and len(color_rgba) == 4:
                self.overlay_color = QColor(*color_rgba)

            self.bottom_image_path = st.get("bottom_image_path", self.bottom_image_path)
            self.top_image_path = st.get("top_image_path", self.top_image_path)
            self.bottom_crop = st.get("bottom_crop", self.bottom_crop)
            self.top_crop = st.get("top_crop", self.top_crop)
            self.bottom_offset_x = st.get("bottom_offset_x", self.bottom_offset_x)
            self.bottom_offset_y = st.get("bottom_offset_y", self.bottom_offset_y)
            self.top_offset_x = st.get("top_offset_x", self.top_offset_x)
            self.top_offset_y = st.get("top_offset_y", self.top_offset_y)

            self.check_sites, _ = normalize_check_sites(
                st.get("check_sites", self.check_sites)
            )

            self.custom_links = st.get("custom_links", self.custom_links)

        subs = data.get("subscriptions")
        if isinstance(subs, list):
            self.subscriptions = subs
            self.active_subscription_index = data.get("active_subscription_index", 0)

        dd = data.get("direct_domains")
        if isinstance(dd, list):
            try:
                with open(self.exc_file, "w", encoding="utf-8") as f:
                    f.write("".join(dd) if any("\n" in x for x in dd) else "\n".join(dd) + "\n")
            except Exception as e:
                log_exception("import direct_domains failed")

        wd = data.get("warp_domains")
        if isinstance(wd, list):
            try:
                with open(self.warp_file, "w", encoding="utf-8") as f:
                    f.write("".join(wd) if any("\n" in x for x in wd) else "\n".join(wd) + "\n")
            except Exception as e:
                log_exception("import warp_domains failed")

        da = data.get("direct_apps")
        if isinstance(da, list):
            try:
                apps_path = getattr(self, "apps_file", os.path.join(WORK_DIR, "direct_apps.txt"))
                with open(apps_path, "w", encoding="utf-8") as f:
                    f.write("".join(da) if any("\n" in x for x in da) else "\n".join(da) + "\n")
            except Exception as e:
                log_exception("import direct_apps failed")

        va = data.get("vpn_apps")
        if isinstance(va, list):
            try:
                vpn_apps_path = getattr(self, "vpn_apps_file", os.path.join(WORK_DIR, "vpn_apps.txt"))
                with open(vpn_apps_path, "w", encoding="utf-8") as f:
                    f.write("".join(va) if any("\n" in x for x in va) else "\n".join(va) + "\n")
            except Exception:
                log_exception("import vpn_apps failed")

        self.save_settings()
        self.central.update()
        return True, "Все настройки и подписки успешно импортированы!"


def watch_session(pid):
    """Observe one GUI process. Never resume after normal exit or End Task."""
    import ctypes
    from ctypes import wintypes
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = kernel.OpenProcess(0x101000, False, pid)
    if not handle:
        appcore.write_session_log("[GUARD] Не удалось открыть процесс VPN")
        return
    started = time.monotonic()
    try:
        appcore.write_session_log(f"[GUARD] Контроль PID {pid}")
        code = wintypes.DWORD()
        if kernel.WaitForSingleObject(handle, 0xffffffff) != 0:
            return
        if not kernel.GetExitCodeProcess(handle, ctypes.byref(code)):
            return
    finally:
        kernel.CloseHandle(handle)
    appcore.write_session_log(f"[GUARD] PID {pid} завершён с кодом {code.value:#x}")
    if not should_resume_after_exit(code.value, time.monotonic() - started):
        return
    time.sleep(2)
    subprocess.Popen([sys.executable, "--start-vpn", "--recovered"],
                     env={**os.environ, "PYINSTALLER_RESET_ENVIRONMENT": "1"})


def should_resume_after_exit(code, uptime):
    # Only known native faults / CRT abort. Don't restart on kill or shutdown.
    return uptime >= 60 and code in (3, 0xc0000005, 0xc0000409, 0xc0000374, 0x40000015)


if __name__ == "__main__":
    try:
        if "--watch-session" in sys.argv and getattr(sys, "frozen", False):
            watch_session(int(sys.argv[sys.argv.index("--watch-session") + 1]))
            sys.exit(0)
        app = QApplication(sys.argv)
        app.setStyle("Fusion")
        app.setPalette(QPalette(QColor("#F2F2F7")))
        if "--smoke-test" in sys.argv:
            # Packaging check used before publishing a release. It verifies
            # Python/PyQt imports and QApplication startup without touching
            # the instance lock, user proxy settings, Xray or the TUN.
            QTimer.singleShot(0, app.quit)
            sys.exit(app.exec())
        instance_lock = QLockFile(os.path.join(APP_DIR, "gibvpn.lock"))
        # An elevated replacement can start a fraction earlier than the old
        # process releases its lock.  Give that intentional hand-off time.
        if not instance_lock.tryLock(3000 if "--start-vpn" in sys.argv else 0):
            QMessageBox.warning(
                None, "GibVPN",
                "Приложение GibVPN уже запущено!"
            )
            sys.exit(0)

        import faulthandler
        crash_file = open(os.path.join(APP_DIR, "faults.log"), "a", encoding="utf-8")
        faulthandler.enable(crash_file)
        app.aboutToQuit.connect(lambda: appcore.write_session_log("[GUI] Завершение приложения"))
        win = GibVPNApp()
        if "--recovered" in sys.argv:
            win.log("[GUARD] Перезапуск после аварии")
            if win._tray:
                win._tray.showMessage("GibVPN", "Восстанавливаю VPN после аварии приложения")
        win.show()
        try:
            from agent_api import AgentAPI
            win.agent_api = AgentAPI(win)
            win.agent_api.start()
            win.log(f"[API] control-API: http://127.0.0.1:7781 "
                    f"(token: {APP_DIR}\\agent_api.json)")
        except Exception as e:
            log_exception("AgentAPI failed to start")
        if "--start-vpn" in sys.argv:
            # Used by the proxy -> TUN hand-off: the elevated replacement
            # resumes the connection after the old process released its lock.
            QTimer.singleShot(750, win.toggle_vpn)
        sys.exit(app.exec())
    except Exception as e:
        log_exception("Uncaught exception in main window")
        raise

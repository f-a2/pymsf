#!/usr/bin/env python3

import sys
import os
import subprocess

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QTabWidget, QLabel, QLineEdit, QPushButton, QTextEdit, QTableWidget,
    QTableWidgetItem, QHeaderView, QSpinBox, QComboBox, QFrame,
    QSplitter, QProgressBar, QGroupBox, QGridLayout, QMessageBox,
    QFileDialog, QStatusBar
)
from PyQt6.QtCore import Qt, QThread, pyqtSignal, QTimer
from PyQt6.QtGui import QFont, QColor, QPalette, QTextCursor, QIcon

from core.scanner import port_scan, host_discovery, detect_os, service_version_detect
from core.vulndb import search_vulns, get_vuln_by_port, save_scan_result, get_scan_history, get_scan_by_id, init_db
from core.reporter import generate_html_report, generate_json_report

DARK_STYLE = """
QMainWindow, QWidget {
    background-color: #0d0d1a;
    color: #e0e0e0;
    font-family: 'Segoe UI', 'Ubuntu', sans-serif;
}
QTabWidget::pane {
    border: 1px solid #1e1e3a;
    background-color: #0d0d1a;
    border-radius: 6px;
}
QTabBar::tab {
    background: #1a1a2e;
    color: #8888aa;
    padding: 10px 24px;
    border: 1px solid #1e1e3a;
    border-bottom: none;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    font-size: 13px;
    min-width: 120px;
}
QTabBar::tab:selected {
    background: #0d0d1a;
    color: #00ff88;
    border-bottom: 2px solid #00ff88;
}
QTabBar::tab:hover:!selected {
    background: #16213e;
    color: #cccccc;
}
QLineEdit {
    background: #1a1a2e;
    border: 1px solid #2a2a4a;
    border-radius: 6px;
    padding: 8px 12px;
    color: #e0e0e0;
    font-size: 13px;
}
QLineEdit:focus {
    border: 1px solid #00ff88;
}
QSpinBox, QComboBox {
    background: #1a1a2e;
    border: 1px solid #2a2a4a;
    border-radius: 6px;
    padding: 7px 10px;
    color: #e0e0e0;
    font-size: 13px;
}
QSpinBox:focus, QComboBox:focus {
    border: 1px solid #00ff88;
}
QComboBox::drop-down {
    border: none;
    width: 24px;
}
QComboBox QAbstractItemView {
    background: #1a1a2e;
    color: #e0e0e0;
    selection-background-color: #00ff8833;
    border: 1px solid #2a2a4a;
}
QPushButton {
    background: #00ff88;
    color: #000000;
    border: none;
    border-radius: 6px;
    padding: 9px 22px;
    font-size: 13px;
    font-weight: bold;
}
QPushButton:hover {
    background: #00cc6a;
}
QPushButton:pressed {
    background: #009950;
}
QPushButton:disabled {
    background: #2a2a4a;
    color: #555577;
}
QPushButton#danger {
    background: #dc3545;
    color: white;
}
QPushButton#danger:hover {
    background: #b02a37;
}
QPushButton#secondary {
    background: #1a1a2e;
    color: #00ff88;
    border: 1px solid #00ff88;
}
QPushButton#secondary:hover {
    background: #00ff8822;
}
QTextEdit {
    background: #0a0a14;
    border: 1px solid #1e1e3a;
    border-radius: 6px;
    color: #00ff88;
    font-family: 'Courier New', 'Consolas', monospace;
    font-size: 12px;
    padding: 8px;
}
QTableWidget {
    background: #0d0d1a;
    border: 1px solid #1e1e3a;
    border-radius: 6px;
    gridline-color: #1a1a2e;
    color: #e0e0e0;
    font-size: 12px;
}
QTableWidget::item {
    padding: 6px 10px;
}
QTableWidget::item:selected {
    background: #00ff8822;
    color: #00ff88;
}
QHeaderView::section {
    background: #1a1a2e;
    color: #00ff88;
    padding: 8px 10px;
    border: none;
    border-bottom: 1px solid #2a2a4a;
    font-weight: bold;
    font-size: 12px;
}
QProgressBar {
    background: #1a1a2e;
    border: none;
    border-radius: 4px;
    height: 6px;
    text-align: center;
    color: transparent;
}
QProgressBar::chunk {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #00ff88, stop:1 #00aaff);
    border-radius: 4px;
}
QGroupBox {
    border: 1px solid #1e1e3a;
    border-radius: 8px;
    margin-top: 12px;
    padding-top: 10px;
    color: #8888aa;
    font-size: 12px;
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 12px;
    padding: 0 6px;
    color: #00ff88;
}
QLabel {
    color: #8888aa;
    font-size: 12px;
}
QLabel#title {
    color: #00ff88;
    font-size: 18px;
    font-weight: bold;
}
QLabel#value {
    color: #e0e0e0;
    font-size: 13px;
}
QLabel#stat_critical { color: #dc3545; font-size: 28px; font-weight: bold; }
QLabel#stat_high     { color: #fd7e14; font-size: 28px; font-weight: bold; }
QLabel#stat_medium   { color: #ffc107; font-size: 28px; font-weight: bold; }
QLabel#stat_open     { color: #00ff88; font-size: 28px; font-weight: bold; }
QStatusBar {
    background: #1a1a2e;
    color: #8888aa;
    font-size: 11px;
    border-top: 1px solid #2a2a4a;
}
QSplitter::handle {
    background: #1e1e3a;
}
QScrollBar:vertical {
    background: #0d0d1a;
    width: 8px;
    border-radius: 4px;
}
QScrollBar::handle:vertical {
    background: #2a2a4a;
    border-radius: 4px;
    min-height: 20px;
}
QScrollBar::handle:vertical:hover {
    background: #00ff8844;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
"""


class ScanWorker(QThread):
    log_signal = pyqtSignal(str)
    result_signal = pyqtSignal(dict, list, str)
    done_signal = pyqtSignal()

    def __init__(self, host, port_range, threads):
        super().__init__()
        self.host = host
        self.port_range = port_range
        self.threads = threads

    def run(self):
        self.log_signal.emit(f"[*] بدء الفحص: {self.host}")
        self.log_signal.emit(f"[*] النطاق: {self.port_range}  |  الخيوط: {self.threads}")

        scan_data = port_scan(self.host, self.port_range, self.threads)

        if "error" in scan_data:
            self.log_signal.emit(f"[-] خطأ: {scan_data['error']}")
            self.done_signal.emit()
            return

        ports = scan_data.get("ports", [])
        self.log_signal.emit(f"[+] منافذ مفتوحة: {len(ports)}")

        for p in ports:
            self.log_signal.emit(f"    {p['port']:5}/tcp  مفتوح  {p['service']}")

        detected_vulns = []
        seen = set()
        for p in ports:
            for v in get_vuln_by_port(p["port"]):
                if v["id"] not in seen:
                    seen.add(v["id"])
                    detected_vulns.append(v)

        if detected_vulns:
            self.log_signal.emit(f"\n[!] ثغرات محتملة: {len(detected_vulns)}")
            for v in detected_vulns:
                self.log_signal.emit(f"    [{v['severity']}] {v['name']} (CVE: {v['id']})")

        os_guess = detect_os(self.host)
        self.log_signal.emit(f"\n[*] نظام التشغيل المقدّر: {os_guess}")

        save_scan_result(self.host, ports, detected_vulns, os_guess)
        self.log_signal.emit("[+] تم حفظ النتائج في السجل")

        self.result_signal.emit(scan_data, detected_vulns, os_guess)
        self.done_signal.emit()


class DiscoverWorker(QThread):
    log_signal = pyqtSignal(str)
    result_signal = pyqtSignal(list)
    done_signal = pyqtSignal()

    def __init__(self, network):
        super().__init__()
        self.network = network

    def run(self):
        self.log_signal.emit(f"[*] فحص الشبكة: {self.network}")
        result = host_discovery(self.network)

        if "error" in result:
            self.log_signal.emit(f"[-] خطأ: {result['error']}")
            self.done_signal.emit()
            return

        hosts = result.get("live_hosts", [])
        self.log_signal.emit(f"[+] أجهزة حية: {result['count']}")
        for h in hosts:
            self.log_signal.emit(f"    {h}")

        self.result_signal.emit(hosts)
        self.done_signal.emit()


class StatCard(QFrame):
    def __init__(self, label, value="0", color="#00ff88"):
        super().__init__()
        self.setFrameShape(QFrame.Shape.StyledPanel)
        self.setStyleSheet(f"""
            QFrame {{
                background: #1a1a2e;
                border: 1px solid #2a2a4a;
                border-radius: 10px;
                padding: 8px;
            }}
        """)
        layout = QVBoxLayout(self)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.value_label = QLabel(value)
        self.value_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.value_label.setStyleSheet(f"color: {color}; font-size: 30px; font-weight: bold; background: transparent; border: none;")

        self.text_label = QLabel(label)
        self.text_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.text_label.setStyleSheet("color: #8888aa; font-size: 11px; background: transparent; border: none;")

        layout.addWidget(self.value_label)
        layout.addWidget(self.text_label)

    def set_value(self, v):
        self.value_label.setText(str(v))


class ScannerTab(QWidget):
    def __init__(self):
        super().__init__()
        self.last_scan = None
        self.last_vulns = []
        self.last_os = "Unknown"
        self.worker = None
        self._build_ui()

    def _build_ui(self):
        main = QVBoxLayout(self)
        main.setContentsMargins(16, 16, 16, 16)
        main.setSpacing(12)

        config_group = QGroupBox("إعدادات الفحص")
        config_layout = QGridLayout(config_group)
        config_layout.setSpacing(10)

        config_layout.addWidget(QLabel("الهدف (IP / Domain):"), 0, 0)
        self.host_input = QLineEdit()
        self.host_input.setPlaceholderText("مثال: 192.168.1.1 أو example.com")
        config_layout.addWidget(self.host_input, 0, 1)

        config_layout.addWidget(QLabel("نطاق المنافذ:"), 0, 2)
        self.port_input = QLineEdit("common")
        self.port_input.setPlaceholderText("common | 1-1024 | 80,443,22")
        config_layout.addWidget(self.port_input, 0, 3)

        config_layout.addWidget(QLabel("عدد الخيوط:"), 1, 0)
        self.threads_spin = QSpinBox()
        self.threads_spin.setRange(10, 500)
        self.threads_spin.setValue(100)
        config_layout.addWidget(self.threads_spin, 1, 1)

        btn_layout = QHBoxLayout()
        self.scan_btn = QPushButton("  ابدأ الفحص")
        self.scan_btn.setMinimumHeight(38)
        self.scan_btn.clicked.connect(self.start_scan)

        self.stop_btn = QPushButton("  إيقاف")
        self.stop_btn.setObjectName("danger")
        self.stop_btn.setMinimumHeight(38)
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self.stop_scan)

        btn_layout.addWidget(self.scan_btn)
        btn_layout.addWidget(self.stop_btn)
        config_layout.addLayout(btn_layout, 1, 2, 1, 2)
        main.addWidget(config_group)

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setVisible(False)
        self.progress.setFixedHeight(6)
        main.addWidget(self.progress)

        stats_layout = QHBoxLayout()
        self.stat_ports   = StatCard("منافذ مفتوحة", "0", "#00ff88")
        self.stat_vulns   = StatCard("ثغرات محتملة", "0", "#8888aa")
        self.stat_crit    = StatCard("حرجة CRITICAL", "0", "#dc3545")
        self.stat_high    = StatCard("عالية HIGH",    "0", "#fd7e14")
        self.stat_medium  = StatCard("متوسطة MEDIUM", "0", "#ffc107")
        for s in [self.stat_ports, self.stat_vulns, self.stat_crit, self.stat_high, self.stat_medium]:
            stats_layout.addWidget(s)
        main.addLayout(stats_layout)

        splitter = QSplitter(Qt.Orientation.Vertical)

        ports_group = QGroupBox("المنافذ المفتوحة")
        ports_layout = QVBoxLayout(ports_group)
        self.ports_table = QTableWidget()
        self.ports_table.setColumnCount(4)
        self.ports_table.setHorizontalHeaderLabels(["المنفذ", "الحالة", "الخدمة", "البانر"])
        self.ports_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.ports_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.ports_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.ports_table.verticalHeader().setVisible(False)
        ports_layout.addWidget(self.ports_table)
        splitter.addWidget(ports_group)

        vulns_group = QGroupBox("الثغرات المحتملة")
        vulns_layout = QVBoxLayout(vulns_group)
        self.vulns_table = QTableWidget()
        self.vulns_table.setColumnCount(6)
        self.vulns_table.setHorizontalHeaderLabels(["CVE / ID", "الاسم", "الخطورة", "CVSS", "المنفذ", "الحل"])
        self.vulns_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.vulns_table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self.vulns_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.vulns_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.vulns_table.verticalHeader().setVisible(False)
        vulns_layout.addWidget(self.vulns_table)
        splitter.addWidget(vulns_group)

        log_group = QGroupBox("سجل العمليات")
        log_layout = QVBoxLayout(log_group)
        self.log_output = QTextEdit()
        self.log_output.setReadOnly(True)
        self.log_output.setFixedHeight(160)
        log_layout.addWidget(self.log_output)
        splitter.addWidget(log_group)

        splitter.setSizes([200, 200, 160])
        main.addWidget(splitter)

        report_layout = QHBoxLayout()
        self.html_btn = QPushButton("  تصدير HTML")
        self.html_btn.setObjectName("secondary")
        self.html_btn.clicked.connect(lambda: self.export_report("html"))
        self.json_btn = QPushButton("  تصدير JSON")
        self.json_btn.setObjectName("secondary")
        self.json_btn.clicked.connect(lambda: self.export_report("json"))
        report_layout.addStretch()
        report_layout.addWidget(self.html_btn)
        report_layout.addWidget(self.json_btn)
        main.addLayout(report_layout)

    def start_scan(self):
        host = self.host_input.text().strip()
        if not host:
            QMessageBox.warning(self, "تنبيه", "أدخل عنوان الهدف")
            return

        self.log_output.clear()
        self.ports_table.setRowCount(0)
        self.vulns_table.setRowCount(0)
        for s in [self.stat_ports, self.stat_vulns, self.stat_crit, self.stat_high, self.stat_medium]:
            s.set_value("0")

        self.scan_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.progress.setVisible(True)

        self.worker = ScanWorker(host, self.port_input.text().strip() or "common", self.threads_spin.value())
        self.worker.log_signal.connect(self.append_log)
        self.worker.result_signal.connect(self.on_result)
        self.worker.done_signal.connect(self.on_done)
        self.worker.start()

    def stop_scan(self):
        if self.worker:
            self.worker.terminate()
            self.append_log("[!] تم إيقاف الفحص")
            self.on_done()

    def append_log(self, text):
        self.log_output.append(text)
        self.log_output.moveCursor(QTextCursor.MoveOperation.End)

    def on_result(self, scan_data, vulns, os_guess):
        self.last_scan = scan_data
        self.last_vulns = vulns
        self.last_os = os_guess

        ports = scan_data.get("ports", [])
        self.stat_ports.set_value(len(ports))
        self.stat_vulns.set_value(len(vulns))
        self.stat_crit.set_value(sum(1 for v in vulns if v["severity"] == "CRITICAL"))
        self.stat_high.set_value(sum(1 for v in vulns if v["severity"] == "HIGH"))
        self.stat_medium.set_value(sum(1 for v in vulns if v["severity"] == "MEDIUM"))

        self.ports_table.setRowCount(len(ports))
        for i, p in enumerate(ports):
            self.ports_table.setItem(i, 0, QTableWidgetItem(str(p["port"])))
            status_item = QTableWidgetItem("مفتوح")
            status_item.setForeground(QColor("#00ff88"))
            self.ports_table.setItem(i, 1, status_item)
            self.ports_table.setItem(i, 2, QTableWidgetItem(p["service"]))
            self.ports_table.setItem(i, 3, QTableWidgetItem(p.get("banner", "")[:80]))

        sev_colors = {"CRITICAL": "#dc3545", "HIGH": "#fd7e14", "MEDIUM": "#ffc107", "LOW": "#198754"}
        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        sorted_vulns = sorted(vulns, key=lambda v: sev_order.get(v["severity"], 9))
        self.vulns_table.setRowCount(len(sorted_vulns))
        for i, v in enumerate(sorted_vulns):
            self.vulns_table.setItem(i, 0, QTableWidgetItem(v["id"]))
            self.vulns_table.setItem(i, 1, QTableWidgetItem(v["name"]))
            sev_item = QTableWidgetItem(v["severity"])
            sev_item.setForeground(QColor(sev_colors.get(v["severity"], "#aaaaaa")))
            self.vulns_table.setItem(i, 2, sev_item)
            self.vulns_table.setItem(i, 3, QTableWidgetItem(str(v["cvss"])))
            self.vulns_table.setItem(i, 4, QTableWidgetItem(str(v["port"])))
            self.vulns_table.setItem(i, 5, QTableWidgetItem(v["remediation"]))

    def on_done(self):
        self.scan_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.progress.setVisible(False)

    def export_report(self, fmt):
        if not self.last_scan:
            QMessageBox.warning(self, "تنبيه", "لا يوجد فحص حالي")
            return
        host = self.host_input.text().strip() or "unknown"
        if fmt == "html":
            path = generate_html_report(host, self.last_scan, self.last_vulns, self.last_os)
            QMessageBox.information(self, "تم", f"تم إنشاء التقرير:\n{path}")
            subprocess.Popen(["xdg-open", path])
        else:
            path = generate_json_report(host, self.last_scan, self.last_vulns, self.last_os)
            QMessageBox.information(self, "تم", f"تم إنشاء التقرير:\n{path}")


class DiscoverTab(QWidget):
    def __init__(self):
        super().__init__()
        self.worker = None
        self._build_ui()

    def _build_ui(self):
        main = QVBoxLayout(self)
        main.setContentsMargins(16, 16, 16, 16)
        main.setSpacing(12)

        config_group = QGroupBox("اكتشاف الأجهزة في الشبكة")
        config_layout = QHBoxLayout(config_group)

        config_layout.addWidget(QLabel("الشبكة (CIDR):"))
        self.net_input = QLineEdit()
        self.net_input.setPlaceholderText("مثال: 192.168.1.0/24")
        config_layout.addWidget(self.net_input)

        self.discover_btn = QPushButton("  ابدأ الاكتشاف")
        self.discover_btn.setMinimumHeight(38)
        self.discover_btn.clicked.connect(self.start_discover)
        config_layout.addWidget(self.discover_btn)

        self.stop_btn = QPushButton("  إيقاف")
        self.stop_btn.setObjectName("danger")
        self.stop_btn.setMinimumHeight(38)
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self.stop_discover)
        config_layout.addWidget(self.stop_btn)

        main.addWidget(config_group)

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setVisible(False)
        self.progress.setFixedHeight(6)
        main.addWidget(self.progress)

        self.stat_label = QLabel("الأجهزة الحية: 0")
        self.stat_label.setStyleSheet("color: #00ff88; font-size: 14px; font-weight: bold;")
        main.addWidget(self.stat_label)

        splitter = QSplitter(Qt.Orientation.Horizontal)

        hosts_group = QGroupBox("الأجهزة المكتشفة")
        hosts_layout = QVBoxLayout(hosts_group)
        self.hosts_table = QTableWidget()
        self.hosts_table.setColumnCount(2)
        self.hosts_table.setHorizontalHeaderLabels(["#", "عنوان IP"])
        self.hosts_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.hosts_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.hosts_table.verticalHeader().setVisible(False)
        hosts_layout.addWidget(self.hosts_table)
        splitter.addWidget(hosts_group)

        log_group = QGroupBox("سجل العمليات")
        log_layout = QVBoxLayout(log_group)
        self.log_output = QTextEdit()
        self.log_output.setReadOnly(True)
        log_layout.addWidget(self.log_output)
        splitter.addWidget(log_group)

        splitter.setSizes([400, 400])
        main.addWidget(splitter)

    def start_discover(self):
        network = self.net_input.text().strip()
        if not network:
            QMessageBox.warning(self, "تنبيه", "أدخل نطاق الشبكة")
            return

        self.log_output.clear()
        self.hosts_table.setRowCount(0)
        self.stat_label.setText("الأجهزة الحية: 0")
        self.discover_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.progress.setVisible(True)

        self.worker = DiscoverWorker(network)
        self.worker.log_signal.connect(self.append_log)
        self.worker.result_signal.connect(self.on_result)
        self.worker.done_signal.connect(self.on_done)
        self.worker.start()

    def stop_discover(self):
        if self.worker:
            self.worker.terminate()
            self.append_log("[!] تم الإيقاف")
            self.on_done()

    def append_log(self, text):
        self.log_output.append(text)
        self.log_output.moveCursor(QTextCursor.MoveOperation.End)

    def on_result(self, hosts):
        self.stat_label.setText(f"الأجهزة الحية: {len(hosts)}")
        self.hosts_table.setRowCount(len(hosts))
        for i, h in enumerate(hosts):
            self.hosts_table.setItem(i, 0, QTableWidgetItem(str(i + 1)))
            ip_item = QTableWidgetItem(h)
            ip_item.setForeground(QColor("#00ff88"))
            self.hosts_table.setItem(i, 1, ip_item)

    def on_done(self):
        self.discover_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.progress.setVisible(False)


class VulnDBTab(QWidget):
    def __init__(self):
        super().__init__()
        self._build_ui()
        self.load_all()

    def _build_ui(self):
        main = QVBoxLayout(self)
        main.setContentsMargins(16, 16, 16, 16)
        main.setSpacing(12)

        search_group = QGroupBox("البحث في قاعدة الثغرات")
        search_layout = QGridLayout(search_group)

        search_layout.addWidget(QLabel("كلمة البحث:"), 0, 0)
        self.kw_input = QLineEdit()
        self.kw_input.setPlaceholderText("اسم الثغرة أو الوصف...")
        search_layout.addWidget(self.kw_input, 0, 1)

        search_layout.addWidget(QLabel("المنفذ:"), 0, 2)
        self.port_input = QLineEdit()
        self.port_input.setPlaceholderText("مثال: 445")
        self.port_input.setMaximumWidth(100)
        search_layout.addWidget(self.port_input, 0, 3)

        search_layout.addWidget(QLabel("الخطورة:"), 1, 0)
        self.sev_combo = QComboBox()
        self.sev_combo.addItems(["الكل", "CRITICAL", "HIGH", "MEDIUM", "LOW"])
        search_layout.addWidget(self.sev_combo, 1, 1)

        self.search_btn = QPushButton("  بحث")
        self.search_btn.setMinimumHeight(36)
        self.search_btn.clicked.connect(self.do_search)
        search_layout.addWidget(self.search_btn, 1, 2)

        self.reset_btn = QPushButton("  عرض الكل")
        self.reset_btn.setObjectName("secondary")
        self.reset_btn.setMinimumHeight(36)
        self.reset_btn.clicked.connect(self.load_all)
        search_layout.addWidget(self.reset_btn, 1, 3)

        main.addWidget(search_group)

        self.count_label = QLabel("الثغرات: 0")
        self.count_label.setStyleSheet("color: #00ff88; font-size: 13px;")
        main.addWidget(self.count_label)

        self.table = QTableWidget()
        self.table.setColumnCount(7)
        self.table.setHorizontalHeaderLabels(["CVE / ID", "الاسم", "الخدمة", "المنفذ", "الخطورة", "CVSS", "الوصف"])
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(6, QHeaderView.ResizeMode.Stretch)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.itemSelectionChanged.connect(self.show_details)
        main.addWidget(self.table)

        self.detail_box = QTextEdit()
        self.detail_box.setReadOnly(True)
        self.detail_box.setFixedHeight(120)
        self.detail_box.setPlaceholderText("اختر ثغرة لعرض تفاصيلها...")
        main.addWidget(self.detail_box)

    def load_all(self):
        self.kw_input.clear()
        self.port_input.clear()
        self.sev_combo.setCurrentIndex(0)
        self._display(search_vulns())

    def do_search(self):
        kw = self.kw_input.text().strip() or None
        port_text = self.port_input.text().strip()
        port = int(port_text) if port_text.isdigit() else None
        sev_text = self.sev_combo.currentText()
        sev = None if sev_text == "الكل" else sev_text
        self._display(search_vulns(port=port, severity=sev, keyword=kw))

    def _display(self, results):
        sev_colors = {"CRITICAL": "#dc3545", "HIGH": "#fd7e14", "MEDIUM": "#ffc107", "LOW": "#198754"}
        sev_order  = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        results = sorted(results, key=lambda v: sev_order.get(v["severity"], 9))

        self.count_label.setText(f"الثغرات: {len(results)}")
        self.table.setRowCount(len(results))
        self._vuln_data = results

        for i, v in enumerate(results):
            self.table.setItem(i, 0, QTableWidgetItem(v["id"]))
            self.table.setItem(i, 1, QTableWidgetItem(v["name"]))
            self.table.setItem(i, 2, QTableWidgetItem(v["service"]))
            self.table.setItem(i, 3, QTableWidgetItem(str(v["port"])))
            sev_item = QTableWidgetItem(v["severity"])
            sev_item.setForeground(QColor(sev_colors.get(v["severity"], "#aaaaaa")))
            self.table.setItem(i, 4, sev_item)
            self.table.setItem(i, 5, QTableWidgetItem(str(v["cvss"])))
            self.table.setItem(i, 6, QTableWidgetItem(v["description"]))

    def show_details(self):
        rows = self.table.selectedItems()
        if not rows:
            return
        row = self.table.currentRow()
        if not hasattr(self, "_vuln_data") or row >= len(self._vuln_data):
            return
        v = self._vuln_data[row]
        self.detail_box.setHtml(f"""
            <div style='color:#e0e0e0; font-family:Segoe UI; font-size:12px; direction:rtl;'>
            <b style='color:#00ff88'>{v['name']}</b><br>
            <b>المعرف:</b> <span style='color:#00aaff'>{v['id']}</span> &nbsp;|&nbsp;
            <b>الخطورة:</b> <span style='color:#dc3545'>{v['severity']}</span> &nbsp;|&nbsp;
            <b>CVSS:</b> {v['cvss']}<br><br>
            <b>الوصف:</b> {v['description']}<br><br>
            <b>المتأثرة:</b> {v['affected']}<br><br>
            <b style='color:#00ff88'>الحل:</b> {v['remediation']}
            </div>
        """)


class HistoryTab(QWidget):
    def __init__(self):
        super().__init__()
        self._build_ui()
        self.refresh()

    def _build_ui(self):
        main = QVBoxLayout(self)
        main.setContentsMargins(16, 16, 16, 16)
        main.setSpacing(12)

        top = QHBoxLayout()
        lbl = QLabel("سجل عمليات الفحص السابقة")
        lbl.setStyleSheet("color: #00ff88; font-size: 15px; font-weight: bold;")
        top.addWidget(lbl)
        top.addStretch()

        self.refresh_btn = QPushButton("  تحديث")
        self.refresh_btn.setObjectName("secondary")
        self.refresh_btn.clicked.connect(self.refresh)
        top.addWidget(self.refresh_btn)
        main.addLayout(top)

        self.table = QTableWidget()
        self.table.setColumnCount(4)
        self.table.setHorizontalHeaderLabels(["#", "الهدف", "التاريخ", "نظام التشغيل"])
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.itemDoubleClicked.connect(self.load_selected)
        main.addWidget(self.table)

        self.detail_box = QTextEdit()
        self.detail_box.setReadOnly(True)
        self.detail_box.setFixedHeight(200)
        self.detail_box.setPlaceholderText("انقر نقرًا مزدوجًا على سجل لعرض تفاصيله...")
        main.addWidget(self.detail_box)

    def refresh(self):
        records = get_scan_history()
        self._records = records
        self.table.setRowCount(len(records))
        for i, r in enumerate(records):
            self.table.setItem(i, 0, QTableWidgetItem(str(r["id"])))
            host_item = QTableWidgetItem(r["host"])
            host_item.setForeground(QColor("#00ff88"))
            self.table.setItem(i, 1, host_item)
            self.table.setItem(i, 2, QTableWidgetItem(r["date"]))
            self.table.setItem(i, 3, QTableWidgetItem(r["os"]))

    def load_selected(self, item):
        row = self.table.currentRow()
        if row < 0 or row >= len(self._records):
            return
        scan_id = self._records[row]["id"]
        record = get_scan_by_id(scan_id)
        if not record:
            return

        ports = record["open_ports"]
        vulns = record["detected_vulns"]

        ports_text = "\n".join([f"  {p['port']}/tcp  {p['service']}" for p in ports]) or "  لا توجد"
        vulns_text = "\n".join([f"  [{v['severity']}] {v['name']}" for v in vulns]) or "  لا توجد"

        self.detail_box.setPlainText(
            f"الهدف: {record['host']}\n"
            f"التاريخ: {record['date']}\n"
            f"نظام التشغيل: {record['os_guess']}\n\n"
            f"المنافذ المفتوحة ({len(ports)}):\n{ports_text}\n\n"
            f"الثغرات ({len(vulns)}):\n{vulns_text}"
        )


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("PyMSF - Python Multi-Purpose Security Framework")
        self.setMinimumSize(1100, 750)
        self.resize(1200, 820)
        init_db()
        self._build_ui()

    def _build_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        header = QFrame()
        header.setFixedHeight(60)
        header.setStyleSheet("background: #1a1a2e; border-bottom: 2px solid #00ff88;")
        h_layout = QHBoxLayout(header)
        h_layout.setContentsMargins(20, 0, 20, 0)

        title = QLabel("PyMSF")
        title.setStyleSheet("color: #00ff88; font-size: 22px; font-weight: bold; letter-spacing: 3px;")
        subtitle = QLabel("Python Multi-Purpose Security Framework  |  للاستخدام التعليمي فقط")
        subtitle.setStyleSheet("color: #555577; font-size: 11px;")

        h_layout.addWidget(title)
        h_layout.addWidget(subtitle)
        h_layout.addStretch()
        root.addWidget(header)

        self.tabs = QTabWidget()
        self.scanner_tab  = ScannerTab()
        self.discover_tab = DiscoverTab()
        self.vulndb_tab   = VulnDBTab()
        self.history_tab  = HistoryTab()

        self.tabs.addTab(self.scanner_tab,  "  فحص المنافذ")
        self.tabs.addTab(self.discover_tab, "  اكتشاف الشبكة")
        self.tabs.addTab(self.vulndb_tab,   "  قاعدة الثغرات")
        self.tabs.addTab(self.history_tab,  "  سجل الفحوصات")
        root.addWidget(self.tabs)

        self.status = QStatusBar()
        self.setStatusBar(self.status)
        self.status.showMessage("جاهز  |  PyMSF v1.0  |  للاستخدام التعليمي والاختبار المصرح به فقط")


def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setStyleSheet(DARK_STYLE)
    window = MainWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()

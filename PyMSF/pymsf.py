#!/usr/bin/env python3

import sys
import os
import cmd
import json

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.scanner import port_scan, host_discovery, detect_os, service_version_detect
from core.vulndb import search_vulns, get_vuln_by_port, save_scan_result, get_scan_history, get_scan_by_id, init_db
from core.reporter import generate_html_report, generate_json_report

BANNER = """
\033[32m
██████╗ ██╗   ██╗███╗   ███╗███████╗███████╗
██╔══██╗╚██╗ ██╔╝████╗ ████║██╔════╝██╔════╝
██████╔╝ ╚████╔╝ ██╔████╔██║███████╗█████╗  
██╔═══╝   ╚██╔╝  ██║╚██╔╝██║╚════██║██╔══╝  
██║        ██║   ██║ ╚═╝ ██║███████║██║     
╚═╝        ╚═╝   ╚═╝     ╚═╝╚══════╝╚═╝     
\033[0m
\033[90m         Python Multi-Purpose Security Framework
         للاستخدام التعليمي والاختبار المصرح به فقط
\033[0m
\033[32m  [\033[0mVer 1.0\033[32m]\033[0m  \033[32m[\033[0mPython {pyver}\033[32m]\033[0m  \033[32m[\033[0mLinux\033[32m]\033[0m
""".format(pyver=sys.version.split()[0])

R = "\033[91m"
G = "\033[92m"
Y = "\033[93m"
B = "\033[94m"
C = "\033[96m"
W = "\033[97m"
DIM = "\033[90m"
RESET = "\033[0m"
BOLD = "\033[1m"

def cprint(text, color=W):
    print(f"{color}{text}{RESET}")

def print_table(headers, rows, col_widths=None):
    if not col_widths:
        col_widths = [max(len(str(row[i])) for row in ([headers] + rows)) + 2 for i in range(len(headers))]

    separator = "+" + "+".join(["-" * w for w in col_widths]) + "+"
    print(f"{DIM}{separator}{RESET}")

    header_row = "|" + "|".join(
        f"{G}{str(h).center(w)}{RESET}" for h, w in zip(headers, col_widths)
    ) + "|"
    print(header_row)
    print(f"{DIM}{separator}{RESET}")

    for row in rows:
        row_str = "|" + "|".join(
            f" {str(c)[:w-2].ljust(w-2)} " for c, w in zip(row, col_widths)
        ) + "|"
        print(row_str)

    print(f"{DIM}{separator}{RESET}")

class PyMSF(cmd.Cmd):
    intro = BANNER
    prompt = f"{G}pymsf{RESET} {DIM}>{RESET} "

    def __init__(self):
        super().__init__()
        self.current_host = None
        self.last_scan = None
        self.last_vulns = []
        init_db()

    def emptyline(self):
        pass

    def default(self, line):
        cprint(f"[-] أمر غير معروف: {line}  (اكتب 'help' لعرض الأوامر)", R)

    def do_help(self, arg):
        """عرض قائمة الأوامر"""
        commands = [
            ("scan <host> [ports] [threads]", "فحص منافذ الهدف"),
            ("discover <network/CIDR>",       "اكتشاف الأجهزة الحية في الشبكة"),
            ("vulns [port] [severity] [kw]",  "البحث في قاعدة بيانات الثغرات"),
            ("osdetect <host>",               "محاولة تحديد نظام التشغيل"),
            ("version <host> <port>",         "جلب إصدار الخدمة"),
            ("report html",                   "إنشاء تقرير HTML عن آخر فحص"),
            ("report json",                   "إنشاء تقرير JSON عن آخر فحص"),
            ("history",                       "عرض سجل عمليات الفحص السابقة"),
            ("load <id>",                     "تحميل فحص سابق من السجل"),
            ("set host <host>",               "تعيين الهدف الافتراضي"),
            ("info",                          "عرض حالة الجلسة الحالية"),
            ("clear",                         "مسح الشاشة"),
            ("exit / quit",                   "إنهاء البرنامج"),
        ]
        cprint(f"\n{'='*60}", G)
        cprint(f"  الأوامر المتاحة", G)
        cprint(f"{'='*60}", G)
        for cmd_name, desc in commands:
            print(f"  {C}{cmd_name:<35}{RESET}  {DIM}{desc}{RESET}")
        print()

    def do_set(self, arg):
        """تعيين متغير: set host <value>"""
        parts = arg.strip().split()
        if len(parts) >= 2 and parts[0].lower() == "host":
            self.current_host = parts[1]
            cprint(f"[+] تم تعيين الهدف: {self.current_host}", G)
        else:
            cprint("[-] الاستخدام: set host <IP أو Domain>", Y)

    def do_info(self, arg):
        """عرض حالة الجلسة"""
        cprint(f"\n{'='*40}", G)
        cprint("  حالة الجلسة الحالية", G)
        cprint(f"{'='*40}", G)
        print(f"  الهدف الحالي : {C}{self.current_host or 'غير محدد'}{RESET}")
        if self.last_scan:
            open_ports = len(self.last_scan.get("ports", []))
            print(f"  منافذ مفتوحة : {G}{open_ports}{RESET}")
            print(f"  ثغرات مكتشفة : {R}{len(self.last_vulns)}{RESET}")
        print()

    def do_scan(self, arg):
        """فحص منافذ: scan <host> [port_range] [threads]
مثال: scan 192.168.1.1
      scan 192.168.1.1 1-1000
      scan 192.168.1.1 80,443,22 50"""
        parts = arg.strip().split()
        if not parts:
            if self.current_host:
                host = self.current_host
                port_range = "common"
                threads = 100
            else:
                cprint("[-] الاستخدام: scan <host> [port_range] [threads]", Y)
                return
        else:
            host = parts[0]
            port_range = parts[1] if len(parts) > 1 else "common"
            threads = int(parts[2]) if len(parts) > 2 else 100

        self.current_host = host

        cprint(f"\n[*] بدء الفحص: {host}", B)
        cprint(f"[*] النطاق: {port_range} | الخيوط: {threads}", DIM)
        print()

        self.last_scan = port_scan(host, port_range, threads)

        if "error" in self.last_scan:
            cprint(f"[-] خطأ: {self.last_scan['error']}", R)
            return

        ports = self.last_scan.get("ports", [])

        if not ports:
            cprint("[!] لم يتم اكتشاف أي منافذ مفتوحة", Y)
        else:
            cprint(f"[+] تم اكتشاف {len(ports)} منفذ مفتوح:\n", G)
            rows = []
            for p in ports:
                banner = p.get("banner", "")[:50]
                rows.append([p["port"], "مفتوح", p["service"], banner])
            print_table(
                ["المنفذ", "الحالة", "الخدمة", "البانر"],
                rows,
                col_widths=[10, 10, 15, 55]
            )

        self.last_vulns = []
        detected_ports = [p["port"] for p in ports]

        for port in detected_ports:
            vulns = get_vuln_by_port(port)
            self.last_vulns.extend(vulns)

        unique_ids = set()
        unique_vulns = []
        for v in self.last_vulns:
            if v["id"] not in unique_ids:
                unique_ids.add(v["id"])
                unique_vulns.append(v)
        self.last_vulns = unique_vulns

        if self.last_vulns:
            cprint(f"\n[!] ثغرات محتملة مرتبطة بالمنافذ المفتوحة ({len(self.last_vulns)}):\n", R)
            rows = []
            severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
            sorted_vulns = sorted(self.last_vulns, key=lambda v: severity_order.get(v["severity"], 9))
            for v in sorted_vulns:
                sev_color = {"CRITICAL": R, "HIGH": Y, "MEDIUM": C, "LOW": G}.get(v["severity"], W)
                rows.append([
                    v["id"],
                    v["name"][:35],
                    f"{sev_color}{v['severity']}{RESET}",
                    v["cvss"],
                    v["port"]
                ])
            print_table(
                ["CVE / ID", "الاسم", "الخطورة", "CVSS", "المنفذ"],
                rows,
                col_widths=[22, 38, 12, 7, 8]
            )
        else:
            cprint("\n[+] لم يتم العثور على ثغرات مرتبطة مباشرة", G)

        os_guess = detect_os(host)
        cprint(f"\n[*] نظام التشغيل المقدّر: {C}{os_guess}{RESET}", DIM)

        save_scan_result(host, ports, self.last_vulns, os_guess)
        cprint("\n[+] تم حفظ نتائج الفحص في السجل", DIM)
        print()

    def do_discover(self, arg):
        """اكتشاف الأجهزة الحية: discover <network/CIDR>
مثال: discover 192.168.1.0/24"""
        network = arg.strip()
        if not network:
            cprint("[-] الاستخدام: discover <network/CIDR>", Y)
            return

        cprint(f"\n[*] فحص الشبكة: {network}", B)
        cprint(f"[*] جارٍ إرسال Ping لجميع الأجهزة...\n", DIM)

        result = host_discovery(network)

        if "error" in result:
            cprint(f"[-] خطأ: {result['error']}", R)
            return

        hosts = result.get("live_hosts", [])
        cprint(f"[+] تم اكتشاف {result['count']} جهاز حي:\n", G)

        if hosts:
            for i, h in enumerate(hosts, 1):
                print(f"  {G}{i:3}.{RESET}  {C}{h}{RESET}")
        else:
            cprint("  لا توجد أجهزة تستجيب على Ping", Y)

        print()

    def do_vulns(self, arg):
        """البحث في قاعدة الثغرات: vulns [port=X] [severity=X] [kw=X]
مثال: vulns
      vulns port=445
      vulns severity=CRITICAL
      vulns kw=smb"""
        parts = arg.strip().split()
        kwargs = {}

        for part in parts:
            if "=" in part:
                key, val = part.split("=", 1)
                kwargs[key.lower()] = val

        port = int(kwargs["port"]) if "port" in kwargs else None
        severity = kwargs.get("severity")
        keyword = kwargs.get("kw")

        results = search_vulns(port=port, severity=severity, keyword=keyword)

        if not results:
            cprint("[!] لم يتم العثور على ثغرات بهذه المعايير", Y)
            return

        cprint(f"\n[+] نتائج البحث ({len(results)} ثغرة):\n", G)

        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        results.sort(key=lambda v: severity_order.get(v["severity"], 9))

        for v in results:
            sev_color = {"CRITICAL": R, "HIGH": Y, "MEDIUM": C, "LOW": G}.get(v["severity"], W)
            cprint(f"{'─'*65}", DIM)
            print(f"  {BOLD}ID:{RESET}        {C}{v['id']}{RESET}")
            print(f"  {BOLD}الاسم:{RESET}     {W}{v['name']}{RESET}")
            print(f"  {BOLD}الخدمة:{RESET}    {v['service']} (:{v['port']})")
            print(f"  {BOLD}الخطورة:{RESET}   {sev_color}{v['severity']}{RESET}  |  CVSS: {v['cvss']}")
            print(f"  {BOLD}الوصف:{RESET}     {DIM}{v['description']}{RESET}")
            print(f"  {BOLD}الحل:{RESET}      {G}{v['remediation']}{RESET}")

        cprint(f"{'─'*65}\n", DIM)

    def do_osdetect(self, arg):
        """تحديد نظام التشغيل: osdetect <host>"""
        host = arg.strip() or self.current_host
        if not host:
            cprint("[-] الاستخدام: osdetect <host>", Y)
            return

        cprint(f"\n[*] فحص نظام التشغيل لـ {host}...", B)
        os_guess = detect_os(host)
        cprint(f"[+] نظام التشغيل المقدّر: {C}{os_guess}{RESET}\n", G)

    def do_version(self, arg):
        """جلب إصدار الخدمة: version <host> <port>
مثال: version 192.168.1.1 22"""
        parts = arg.strip().split()
        if len(parts) < 2:
            if self.current_host and len(parts) == 1:
                host = self.current_host
                try:
                    port = int(parts[0])
                except Exception:
                    cprint("[-] الاستخدام: version <host> <port>", Y)
                    return
            else:
                cprint("[-] الاستخدام: version <host> <port>", Y)
                return
        else:
            host = parts[0]
            try:
                port = int(parts[1])
            except Exception:
                cprint("[-] يجب أن يكون المنفذ رقماً", Y)
                return

        cprint(f"\n[*] جلب إصدار الخدمة على {host}:{port}...", B)
        result = service_version_detect(host, port)
        cprint(f"[+] الإصدار: {C}{result.get('version', 'Unknown')}{RESET}\n", G)

    def do_report(self, arg):
        """إنشاء تقرير: report html | report json"""
        fmt = arg.strip().lower()
        if not self.last_scan:
            cprint("[-] لا يوجد فحص حالي. قم بتشغيل scan أولاً", Y)
            return

        os_guess = detect_os(self.current_host) if self.current_host else "Unknown"

        if fmt == "html":
            path = generate_html_report(
                self.current_host, self.last_scan, self.last_vulns, os_guess
            )
            cprint(f"\n[+] تم إنشاء تقرير HTML:", G)
            cprint(f"    {C}{path}{RESET}\n", C)
        elif fmt == "json":
            path = generate_json_report(
                self.current_host, self.last_scan, self.last_vulns, os_guess
            )
            cprint(f"\n[+] تم إنشاء تقرير JSON:", G)
            cprint(f"    {C}{path}{RESET}\n", C)
        else:
            cprint("[-] الاستخدام: report html | report json", Y)

    def do_history(self, arg):
        """عرض سجل الفحوصات السابقة"""
        records = get_scan_history()
        if not records:
            cprint("[!] لا يوجد سجل فحوصات", Y)
            return

        cprint(f"\n[+] سجل الفحوصات ({len(records)}):\n", G)
        rows = [[r["id"], r["host"], r["date"], r["os"]] for r in records]
        print_table(
            ["#", "الهدف", "التاريخ", "نظام التشغيل"],
            rows,
            col_widths=[5, 20, 25, 20]
        )
        print()

    def do_load(self, arg):
        """تحميل فحص سابق: load <id>"""
        try:
            scan_id = int(arg.strip())
        except Exception:
            cprint("[-] الاستخدام: load <id>", Y)
            return

        record = get_scan_by_id(scan_id)
        if not record:
            cprint(f"[-] لم يتم العثور على فحص رقم {scan_id}", R)
            return

        self.current_host = record["host"]
        self.last_scan = {"ports": record["open_ports"], "host": record["host"]}
        self.last_vulns = record["detected_vulns"]

        cprint(f"\n[+] تم تحميل الفحص #{scan_id}", G)
        cprint(f"    الهدف: {C}{self.current_host}{RESET}", G)
        cprint(f"    منافذ مفتوحة: {G}{len(self.last_scan['ports'])}{RESET}", G)
        cprint(f"    ثغرات: {R}{len(self.last_vulns)}{RESET}\n", G)

    def do_clear(self, arg):
        """مسح الشاشة"""
        os.system("clear")
        print(BANNER)

    def do_exit(self, arg):
        """إنهاء البرنامج"""
        cprint("\n[*] إلى اللقاء!\n", G)
        return True

    def do_quit(self, arg):
        """إنهاء البرنامج"""
        return self.do_exit(arg)

def main():
    try:
        PyMSF().cmdloop()
    except KeyboardInterrupt:
        cprint("\n\n[*] تم الإيقاف بـ Ctrl+C\n", Y)
        sys.exit(0)

if __name__ == "__main__":
    main()

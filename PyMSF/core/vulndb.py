import sqlite3
import os
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "vulndb.sqlite")

VULNERABILITIES = [
    {
        "id": "CVE-2017-0144",
        "name": "EternalBlue - MS17-010",
        "service": "SMB",
        "port": 445,
        "severity": "CRITICAL",
        "cvss": 9.8,
        "description": "ثغرة في بروتوكول SMB تسمح بتنفيذ كود عن بعد",
        "affected": "Windows XP, 7, Server 2008",
        "remediation": "تطبيق تحديث MS17-010 من Microsoft"
    },
    {
        "id": "CVE-2021-44228",
        "name": "Log4Shell",
        "service": "HTTP",
        "port": 80,
        "severity": "CRITICAL",
        "cvss": 10.0,
        "description": "ثغرة JNDI Injection في مكتبة Log4j تسمح بتنفيذ كود عن بعد",
        "affected": "Apache Log4j 2.0 - 2.14.1",
        "remediation": "التحديث إلى Log4j 2.15.0 أو أعلى"
    },
    {
        "id": "CVE-2019-0708",
        "name": "BlueKeep - RDP RCE",
        "service": "RDP",
        "port": 3389,
        "severity": "CRITICAL",
        "cvss": 9.8,
        "description": "ثغرة في خدمة RDP تسمح بتنفيذ كود عن بعد دون مصادقة",
        "affected": "Windows XP, 7, Server 2003/2008",
        "remediation": "تطبيق تحديثات الأمان من Microsoft"
    },
    {
        "id": "CVE-2020-1472",
        "name": "Zerologon",
        "service": "LDAP/RPC",
        "port": 445,
        "severity": "CRITICAL",
        "cvss": 10.0,
        "description": "ثغرة في Netlogon تسمح بالاستيلاء الكامل على Domain Controller",
        "affected": "Windows Server 2008 R2 - 2019",
        "remediation": "تطبيق تحديث KB4557222"
    },
    {
        "id": "CVE-2021-26855",
        "name": "ProxyLogon - Exchange SSRF",
        "service": "HTTP",
        "port": 443,
        "severity": "CRITICAL",
        "cvss": 9.8,
        "description": "ثغرة SSRF في Microsoft Exchange Server",
        "affected": "Microsoft Exchange Server 2013-2019",
        "remediation": "تطبيق التحديثات الأمنية من Microsoft"
    },
    {
        "id": "CVE-2022-22965",
        "name": "Spring4Shell",
        "service": "HTTP",
        "port": 8080,
        "severity": "CRITICAL",
        "cvss": 9.8,
        "description": "ثغرة RCE في Spring Framework",
        "affected": "Spring Framework 5.3.x < 5.3.18",
        "remediation": "التحديث إلى Spring Framework 5.3.18+"
    },
    {
        "id": "CVE-2014-0160",
        "name": "Heartbleed - OpenSSL",
        "service": "HTTPS",
        "port": 443,
        "severity": "HIGH",
        "cvss": 7.5,
        "description": "ثغرة في OpenSSL تسمح بقراءة ذاكرة الخادم",
        "affected": "OpenSSL 1.0.1 - 1.0.1f",
        "remediation": "التحديث إلى OpenSSL 1.0.1g أو أعلى"
    },
    {
        "id": "CVE-2017-5638",
        "name": "Apache Struts RCE",
        "service": "HTTP",
        "port": 80,
        "severity": "CRITICAL",
        "cvss": 10.0,
        "description": "ثغرة RCE في Apache Struts 2",
        "affected": "Apache Struts 2.3.5 - 2.3.31, 2.5 - 2.5.10",
        "remediation": "التحديث إلى Struts 2.3.32 أو 2.5.10.1"
    },
    {
        "id": "CVE-2018-7600",
        "name": "Drupalgeddon2",
        "service": "HTTP",
        "port": 80,
        "severity": "CRITICAL",
        "cvss": 9.8,
        "description": "ثغرة RCE في نظام إدارة المحتوى Drupal",
        "affected": "Drupal 6.x, 7.x, 8.x",
        "remediation": "التحديث إلى Drupal 7.58 أو 8.5.1+"
    },
    {
        "id": "CVE-2021-21985",
        "name": "VMware vCenter RCE",
        "service": "HTTPS",
        "port": 443,
        "severity": "CRITICAL",
        "cvss": 9.8,
        "description": "ثغرة RCE في VMware vCenter Server",
        "affected": "VMware vCenter Server 6.5, 6.7, 7.0",
        "remediation": "تطبيق تحديث VMSA-2021-0010"
    },
    {
        "id": "CVE-2023-23397",
        "name": "Outlook NTLM Credential Theft",
        "service": "SMTP",
        "port": 25,
        "severity": "CRITICAL",
        "cvss": 9.8,
        "description": "ثغرة في Outlook تسمح بسرقة بيانات NTLM دون تفاعل المستخدم",
        "affected": "Microsoft Outlook 2013-2021",
        "remediation": "تطبيق تحديث CVE-2023-23397"
    },
    {
        "id": "CVE-2022-0847",
        "name": "Dirty Pipe - Linux Privilege Escalation",
        "service": "SSH",
        "port": 22,
        "severity": "HIGH",
        "cvss": 7.8,
        "description": "ثغرة في Linux Kernel تسمح برفع الصلاحيات",
        "affected": "Linux Kernel 5.8 - 5.16.11",
        "remediation": "التحديث إلى Kernel 5.16.11+ أو 5.15.25+"
    },
    {
        "id": "CVE-2019-11510",
        "name": "Pulse Secure VPN RCE",
        "service": "HTTPS",
        "port": 443,
        "severity": "CRITICAL",
        "cvss": 10.0,
        "description": "ثغرة قراءة ملفات عشوائية في Pulse Secure VPN",
        "affected": "Pulse Connect Secure 8.2 - 9.0",
        "remediation": "التحديث إلى الإصدار 9.0R3.4+"
    },
    {
        "id": "CVE-2020-0796",
        "name": "SMBGhost - SMBv3 RCE",
        "service": "SMB",
        "port": 445,
        "severity": "CRITICAL",
        "cvss": 10.0,
        "description": "ثغرة buffer overflow في SMBv3 تسمح بتنفيذ كود عن بعد",
        "affected": "Windows 10 1903/1909, Server 2019 1903/1909",
        "remediation": "تطبيق تحديث KB4551762"
    },
    {
        "id": "GENERIC-FTP-ANON",
        "name": "FTP Anonymous Login",
        "service": "FTP",
        "port": 21,
        "severity": "MEDIUM",
        "cvss": 5.3,
        "description": "خادم FTP يسمح بتسجيل الدخول المجهول",
        "affected": "أي خادم FTP بإعدادات افتراضية",
        "remediation": "تعطيل الدخول المجهول في إعدادات FTP"
    },
    {
        "id": "GENERIC-TELNET",
        "name": "Telnet Enabled",
        "service": "Telnet",
        "port": 23,
        "severity": "HIGH",
        "cvss": 8.1,
        "description": "خدمة Telnet غير مشفرة مفعّلة",
        "affected": "أي جهاز يعمل بـ Telnet",
        "remediation": "الاستبدال بـ SSH وتعطيل Telnet"
    },
    {
        "id": "GENERIC-REDIS-NOAUTH",
        "name": "Redis No Authentication",
        "service": "Redis",
        "port": 6379,
        "severity": "CRITICAL",
        "cvss": 9.8,
        "description": "خادم Redis يعمل بدون كلمة مرور",
        "affected": "Redis بدون إعداد requirepass",
        "remediation": "إضافة كلمة مرور لـ Redis وتقييد الوصول"
    },
    {
        "id": "GENERIC-MONGODB-NOAUTH",
        "name": "MongoDB No Authentication",
        "service": "MongoDB",
        "port": 27017,
        "severity": "CRITICAL",
        "cvss": 9.8,
        "description": "قاعدة بيانات MongoDB مكشوفة بدون مصادقة",
        "affected": "MongoDB بدون --auth",
        "remediation": "تفعيل المصادقة وإغلاق المنفذ خارجياً"
    },
]

def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    c.execute("""
        CREATE TABLE IF NOT EXISTS vulnerabilities (
            id TEXT PRIMARY KEY,
            name TEXT,
            service TEXT,
            port INTEGER,
            severity TEXT,
            cvss REAL,
            description TEXT,
            affected TEXT,
            remediation TEXT
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS scan_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            host TEXT,
            scan_date TEXT,
            open_ports TEXT,
            detected_vulns TEXT,
            os_guess TEXT
        )
    """)

    for vuln in VULNERABILITIES:
        c.execute("""
            INSERT OR REPLACE INTO vulnerabilities
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            vuln["id"], vuln["name"], vuln["service"], vuln["port"],
            vuln["severity"], vuln["cvss"], vuln["description"],
            vuln["affected"], vuln["remediation"]
        ))

    conn.commit()
    conn.close()

def search_vulns(service=None, port=None, severity=None, keyword=None):
    init_db()
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    query = "SELECT * FROM vulnerabilities WHERE 1=1"
    params = []

    if service:
        query += " AND service LIKE ?"
        params.append(f"%{service}%")
    if port:
        query += " AND port = ?"
        params.append(port)
    if severity:
        query += " AND severity = ?"
        params.append(severity.upper())
    if keyword:
        query += " AND (name LIKE ? OR description LIKE ?)"
        params.extend([f"%{keyword}%", f"%{keyword}%"])

    c.execute(query, params)
    rows = c.fetchall()
    conn.close()

    columns = ["id", "name", "service", "port", "severity", "cvss",
               "description", "affected", "remediation"]
    return [dict(zip(columns, row)) for row in rows]

def get_vuln_by_port(port):
    return search_vulns(port=port)

def save_scan_result(host, open_ports, detected_vulns, os_guess="Unknown"):
    init_db()
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    import json
    c.execute("""
        INSERT INTO scan_results (host, scan_date, open_ports, detected_vulns, os_guess)
        VALUES (?, ?, ?, ?, ?)
    """, (
        host,
        datetime.now().isoformat(),
        json.dumps(open_ports),
        json.dumps(detected_vulns),
        os_guess
    ))

    conn.commit()
    conn.close()

def get_scan_history():
    init_db()
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT id, host, scan_date, os_guess FROM scan_results ORDER BY scan_date DESC")
    rows = c.fetchall()
    conn.close()
    return [{"id": r[0], "host": r[1], "date": r[2], "os": r[3]} for r in rows]

def get_scan_by_id(scan_id):
    init_db()
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT * FROM scan_results WHERE id = ?", (scan_id,))
    row = c.fetchone()
    conn.close()
    if row:
        import json
        return {
            "id": row[0], "host": row[1], "date": row[2],
            "open_ports": json.loads(row[3]),
            "detected_vulns": json.loads(row[4]),
            "os_guess": row[5]
        }
    return None

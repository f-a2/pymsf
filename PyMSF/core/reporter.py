import json
import os
from datetime import datetime

REPORTS_DIR = os.path.join(os.path.dirname(__file__), "..", "reports")

def ensure_dir():
    os.makedirs(REPORTS_DIR, exist_ok=True)

def generate_html_report(host, scan_data, vulns, os_guess="Unknown"):
    ensure_dir()
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = os.path.join(REPORTS_DIR, f"report_{host}_{timestamp}.html")

    severity_colors = {
        "CRITICAL": "#dc3545",
        "HIGH": "#fd7e14",
        "MEDIUM": "#ffc107",
        "LOW": "#198754",
        "INFO": "#0dcaf0"
    }

    ports_rows = ""
    for p in scan_data.get("ports", []):
        banner = p.get("banner", "")[:80]
        ports_rows += f"""
        <tr>
            <td><strong>{p['port']}</strong></td>
            <td><span class="badge badge-open">مفتوح</span></td>
            <td>{p['service']}</td>
            <td><small>{banner}</small></td>
        </tr>"""

    vuln_rows = ""
    for v in vulns:
        color = severity_colors.get(v["severity"], "#6c757d")
        vuln_rows += f"""
        <tr>
            <td><code>{v['id']}</code></td>
            <td>{v['name']}</td>
            <td><span class="badge" style="background:{color}">{v['severity']}</span></td>
            <td>{v['cvss']}</td>
            <td>{v['description']}</td>
            <td>{v['remediation']}</td>
        </tr>"""

    critical_count = sum(1 for v in vulns if v["severity"] == "CRITICAL")
    high_count = sum(1 for v in vulns if v["severity"] == "HIGH")
    medium_count = sum(1 for v in vulns if v["severity"] == "MEDIUM")

    html = f"""<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>تقرير فحص أمان - {host}</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #0f0f1a; color: #e0e0e0; direction: rtl; }}
  .header {{ background: linear-gradient(135deg, #1a1a2e, #16213e); padding: 40px; border-bottom: 2px solid #00ff88; }}
  .header h1 {{ color: #00ff88; font-size: 2rem; }}
  .header p {{ color: #8888aa; margin-top: 8px; }}
  .container {{ max-width: 1200px; margin: 0 auto; padding: 30px; }}
  .stats-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 20px; margin: 30px 0; }}
  .stat-card {{ background: #1a1a2e; border: 1px solid #333; border-radius: 12px; padding: 20px; text-align: center; }}
  .stat-card .value {{ font-size: 2.5rem; font-weight: bold; }}
  .stat-card .label {{ color: #8888aa; font-size: 0.9rem; margin-top: 5px; }}
  .critical {{ color: #dc3545; }}
  .high {{ color: #fd7e14; }}
  .medium {{ color: #ffc107; }}
  .section {{ background: #1a1a2e; border: 1px solid #333; border-radius: 12px; padding: 25px; margin: 20px 0; }}
  .section h2 {{ color: #00ff88; margin-bottom: 20px; font-size: 1.3rem; border-bottom: 1px solid #333; padding-bottom: 10px; }}
  table {{ width: 100%; border-collapse: collapse; }}
  th {{ background: #0f0f1a; color: #00ff88; padding: 12px; text-align: right; }}
  td {{ padding: 10px 12px; border-bottom: 1px solid #222; font-size: 0.9rem; }}
  tr:hover {{ background: #252535; }}
  .badge {{ padding: 4px 10px; border-radius: 20px; font-size: 0.8rem; font-weight: bold; color: white; }}
  .badge-open {{ background: #198754; }}
  .info-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 15px; }}
  .info-item {{ display: flex; gap: 10px; }}
  .info-label {{ color: #8888aa; min-width: 120px; }}
  .info-value {{ color: #e0e0e0; }}
  .footer {{ text-align: center; padding: 30px; color: #555; font-size: 0.85rem; }}
</style>
</head>
<body>
<div class="header">
  <div style="max-width:1200px;margin:0 auto">
    <h1>PyMSF - تقرير فحص الأمان</h1>
    <p>الهدف: {host} | التاريخ: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
  </div>
</div>
<div class="container">

  <div class="stats-grid">
    <div class="stat-card">
      <div class="value" style="color:#00ff88">{len(scan_data.get('ports', []))}</div>
      <div class="label">منفذ مفتوح</div>
    </div>
    <div class="stat-card">
      <div class="value" style="color:#6c757d">{len(vulns)}</div>
      <div class="label">ثغرة محتملة</div>
    </div>
    <div class="stat-card">
      <div class="value critical">{critical_count}</div>
      <div class="label">ثغرة حرجة</div>
    </div>
    <div class="stat-card">
      <div class="value high">{high_count}</div>
      <div class="label">ثغرة عالية</div>
    </div>
    <div class="stat-card">
      <div class="value medium">{medium_count}</div>
      <div class="label">ثغرة متوسطة</div>
    </div>
  </div>

  <div class="section">
    <h2>معلومات الهدف</h2>
    <div class="info-grid">
      <div class="info-item">
        <span class="info-label">الهوست:</span>
        <span class="info-value">{host}</span>
      </div>
      <div class="info-item">
        <span class="info-label">IP المحلول:</span>
        <span class="info-value">{scan_data.get('resolved_ip', host)}</span>
      </div>
      <div class="info-item">
        <span class="info-label">نظام التشغيل:</span>
        <span class="info-value">{os_guess}</span>
      </div>
      <div class="info-item">
        <span class="info-label">وقت الفحص:</span>
        <span class="info-value">{scan_data.get('timestamp', 'N/A')}</span>
      </div>
    </div>
  </div>

  <div class="section">
    <h2>المنافذ المفتوحة ({len(scan_data.get('ports', []))})</h2>
    <table>
      <thead><tr><th>المنفذ</th><th>الحالة</th><th>الخدمة</th><th>البانر</th></tr></thead>
      <tbody>{ports_rows if ports_rows else '<tr><td colspan="4" style="text-align:center;color:#555">لا توجد منافذ مفتوحة</td></tr>'}</tbody>
    </table>
  </div>

  <div class="section">
    <h2>الثغرات المحتملة ({len(vulns)})</h2>
    <table>
      <thead><tr><th>CVE</th><th>الاسم</th><th>الخطورة</th><th>CVSS</th><th>الوصف</th><th>الحل</th></tr></thead>
      <tbody>{vuln_rows if vuln_rows else '<tr><td colspan="6" style="text-align:center;color:#198754">لم يتم اكتشاف ثغرات مرتبطة بالمنافذ المفتوحة</td></tr>'}</tbody>
    </table>
  </div>

</div>
<div class="footer">
  تم إنشاء هذا التقرير بواسطة PyMSF | للاستخدام التعليمي فقط
</div>
</body>
</html>"""

    with open(filename, "w", encoding="utf-8") as f:
        f.write(html)

    return filename

def generate_json_report(host, scan_data, vulns, os_guess="Unknown"):
    ensure_dir()
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = os.path.join(REPORTS_DIR, f"report_{host}_{timestamp}.json")

    report = {
        "tool": "PyMSF",
        "generated": datetime.now().isoformat(),
        "target": {
            "host": host,
            "resolved_ip": scan_data.get("resolved_ip", host),
            "os_guess": os_guess
        },
        "scan_results": scan_data,
        "vulnerabilities": vulns,
        "summary": {
            "open_ports": len(scan_data.get("ports", [])),
            "total_vulns": len(vulns),
            "critical": sum(1 for v in vulns if v["severity"] == "CRITICAL"),
            "high": sum(1 for v in vulns if v["severity"] == "HIGH"),
            "medium": sum(1 for v in vulns if v["severity"] == "MEDIUM"),
        }
    }

    with open(filename, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    return filename

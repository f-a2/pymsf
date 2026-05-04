import socket
import concurrent.futures
import ipaddress
import subprocess
import re
from datetime import datetime

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
    1433: "MSSQL", 11211: "Memcached"
}

def scan_port(host, port, timeout=1.0):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        sock.close()
        if result == 0:
            service = COMMON_PORTS.get(port, "Unknown")
            banner = grab_banner(host, port)
            return {"port": port, "state": "open", "service": service, "banner": banner}
    except Exception:
        pass
    return None

def grab_banner(host, port, timeout=2.0):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((host, port))
        if port in [80, 8080, 8443, 443]:
            sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
        else:
            sock.send(b"\r\n")
        banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
        sock.close()
        return banner[:200] if banner else ""
    except Exception:
        return ""

def port_scan(host, port_range="common", threads=100, timeout=1.0):
    results = {"host": host, "timestamp": datetime.now().isoformat(), "ports": []}

    try:
        socket.inet_aton(host)
    except socket.error:
        try:
            host = socket.gethostbyname(host)
            results["resolved_ip"] = host
        except Exception as e:
            results["error"] = f"لا يمكن حل اسم الهوست: {str(e)}"
            return results

    if port_range == "common":
        ports = list(COMMON_PORTS.keys())
    elif "-" in str(port_range):
        start, end = map(int, str(port_range).split("-"))
        ports = range(start, end + 1)
    elif "," in str(port_range):
        ports = list(map(int, str(port_range).split(",")))
    else:
        try:
            ports = [int(port_range)]
        except Exception:
            ports = list(COMMON_PORTS.keys())

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(scan_port, host, port, timeout): port for port in ports}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                results["ports"].append(result)

    results["ports"].sort(key=lambda x: x["port"])
    return results

def host_discovery(network):
    live_hosts = []
    try:
        net = ipaddress.ip_network(network, strict=False)
        hosts = list(net.hosts())

        def ping_host(ip):
            try:
                result = subprocess.run(
                    ["ping", "-c", "1", "-W", "1", str(ip)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL
                )
                if result.returncode == 0:
                    return str(ip)
            except Exception:
                pass
            return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
            futures = [executor.submit(ping_host, ip) for ip in hosts]
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    live_hosts.append(result)

    except Exception as e:
        return {"error": str(e)}

    return {"network": network, "live_hosts": sorted(live_hosts), "count": len(live_hosts)}

def detect_os(host):
    try:
        result = subprocess.run(
            ["ping", "-c", "3", host],
            capture_output=True, text=True, timeout=10
        )
        output = result.stdout
        ttl_match = re.search(r"ttl=(\d+)", output, re.IGNORECASE)
        if ttl_match:
            ttl = int(ttl_match.group(1))
            if ttl <= 64:
                return "Linux / Unix"
            elif ttl <= 128:
                return "Windows"
            else:
                return "Network Device"
    except Exception:
        pass
    return "Unknown"

def service_version_detect(host, port):
    info = {"port": port, "version": "Unknown", "extra": ""}
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(3)
        sock.connect((host, port))

        probes = {
            21: b"",
            22: b"",
            80: b"GET / HTTP/1.1\r\nHost: " + host.encode() + b"\r\n\r\n",
            25: b"EHLO test\r\n",
            3306: b"",
        }

        probe = probes.get(port, b"\r\n")
        if probe:
            sock.send(probe)

        response = sock.recv(1024).decode("utf-8", errors="ignore")
        sock.close()
        info["version"] = response.split("\n")[0].strip()[:100]
        return info
    except Exception:
        return info

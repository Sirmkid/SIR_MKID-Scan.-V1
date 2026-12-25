#!/usr/bin/env python3
"""
SIR_MKID SCAN V1
Termux-friendly network diagnostics and authorized SNI/TLS testing toolkit.
Python standard library only.
"""
from __future__ import annotations
import os, sys, re, json, ssl, socket, time, platform, subprocess, webbrowser
import urllib.request, urllib.parse, urllib.error
from datetime import datetime
from pathlib import Path
from html.parser import HTMLParser
from concurrent.futures import ThreadPoolExecutor, as_completed

APP = "SIR_MKID SCAN V1"
HOME = Path.home() / ".sirmkid_scan"
REPORTS = HOME / "reports"
SNI_LIST = HOME / "sni_hosts.txt"
TIMEOUT = 4
MAX_SNI_HOSTS = 100
PORTS = [21, 22, 25, 53, 80, 110, 143, 443, 445, 587, 993, 995, 8080, 8443]

# ANSI palette
C = {
    "reset":"\033[0m", "bold":"\033[1m", "dim":"\033[2m",
    "cyan":"\033[96m", "blue":"\033[94m", "purple":"\033[95m",
    "green":"\033[92m", "yellow":"\033[93m", "red":"\033[91m",
    "white":"\033[97m", "grey":"\033[90m"
}
def paint(s, color="white", bold=False):
    if not sys.stdout.isatty(): return str(s)
    return (C["bold"] if bold else "") + C.get(color, "") + str(s) + C["reset"]

def clear():
    os.system("clear" if os.name != "nt" else "cls")

def stamp():
    return datetime.now().astimezone().isoformat(timespec="seconds")

def ensure_dirs():
    REPORTS.mkdir(parents=True, exist_ok=True)
    HOME.mkdir(parents=True, exist_ok=True)

def banner():
    print(paint("╔══════════════════════════════════════════════════════════════╗", "cyan", True))
    print(paint("║                         SIR_MKID                              ║", "purple", True))
    print(paint("║                         SCAN V1                               ║", "cyan", True))
    print(paint("║        NETWORK DIAGNOSTICS  •  TLS INTELLIGENCE                ║", "blue", True))
    print(paint("╚══════════════════════════════════════════════════════════════╝", "cyan", True))
    print(paint("  [SYSTEM] ", "green", True) + paint("Ready  ", "white") +
          paint("[MODE] ", "purple", True) + paint("Local / Authorized Testing", "white"))
    print(paint("  " + datetime.now().astimezone().strftime("%A, %d %b %Y  %H:%M:%S %Z"), "grey"))
    print()

def ask(prompt, default=""):
    try:
        v = input(paint(prompt, "yellow", True)).strip()
        return v if v else default
    except (EOFError, KeyboardInterrupt):
        print()
        return default

def pause():
    input(paint("\nPress Enter to return to menu...", "grey"))

def valid_host(value):
    value = value.strip()
    if not value or len(value) > 253 or any(x in value for x in ("/", " ", "@")):
        return False
    try:
        socket.inet_pton(socket.AF_INET, value); return True
    except OSError: pass
    try:
        socket.inet_pton(socket.AF_INET6, value); return True
    except OSError: pass
    return bool(re.fullmatch(r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*\.?", value))

def get_target(prompt="Hostname or IP: "):
    h = ask(prompt)
    if not valid_host(h):
        print(paint("Invalid hostname or IP address.", "red")); return None
    return h

def resolve_host(host):
    try:
        rows = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        return sorted({r[4][0] for r in rows})
    except socket.gaierror as e:
        return {"error": str(e)}

def tcp_check(host, port, timeout=TIMEOUT):
    start = time.perf_counter()
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return {"port": int(port), "status": "open", "ms": round((time.perf_counter()-start)*1000, 2)}
    except Exception as e:
        return {"port": int(port), "status": "closed/filtered", "reason": str(e)[:120]}

def ping_host(host):
    flag = "-n" if os.name == "nt" else "-c"
    cmd = ["ping", flag, "1", host]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=6)
        out = (p.stdout or p.stderr).strip()
        return {"success": p.returncode == 0, "output": out[-1200:]}
    except Exception as e:
        return {"success": False, "output": str(e)}

def dns_scan(host):
    result = {"host": host, "checked_at": stamp()}
    ips = resolve_host(host)
    result["addresses"] = ips
    try:
        result["reverse_dns"] = [socket.gethostbyaddr(ip)[0] for ip in ips] if isinstance(ips, list) else []
    except Exception:
        result["reverse_dns"] = []
    return result

def website_check(host):
    url = host if host.startswith(("http://", "https://")) else "https://" + host
    req = urllib.request.Request(url, headers={"User-Agent":"SIR_MKID_SCAN_V1/1.0"}, method="GET")
    start = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            body = r.read(120000).decode("utf-8", "replace")
            return {"url": url, "status": r.status, "final_url": r.geturl(),
                    "content_type": r.headers.get("Content-Type", ""),
                    "server": r.headers.get("Server", "Not disclosed"),
                    "bytes_sampled": len(body), "response_ms": round((time.perf_counter()-start)*1000, 2)}
    except Exception as e:
        return {"url": url, "error": str(e), "response_ms": round((time.perf_counter()-start)*1000, 2)}

def ip_info():
    print(paint("\nPublic IP lookup uses an external IP-information service.", "grey"))
    try:
        req = urllib.request.Request("https://ipwho.is/", headers={"User-Agent":"SIR_MKID_SCAN_V1"})
        with urllib.request.urlopen(req, timeout=7) as r:
            data = json.loads(r.read(200000).decode())
        keys = ["ip", "type", "continent", "country", "region", "city", "connection", "timezone"]
        return {k: data.get(k) for k in keys if data.get(k) is not None}
    except Exception as e:
        return {"error": str(e)}

def whois_lookup(host):
    try:
        domain = host.split(":")[0].strip()
        p = subprocess.run(["whois", domain], capture_output=True, text=True, timeout=12)
        return {"domain": domain, "output": (p.stdout or p.stderr)[:6000], "returncode": p.returncode}
    except FileNotFoundError:
        return {"error": "The optional 'whois' command is not installed. Install with: pkg install whois"}
    except Exception as e:
        return {"error": str(e)}

def device_info():
    return {"platform": platform.platform(), "system": platform.system(), "release": platform.release(),
            "machine": platform.machine(), "python": platform.python_version(),
            "hostname": socket.gethostname(), "termux_prefix": os.environ.get("PREFIX", "Not detected")}

def vpn_info():
    hints = []
    for key in ("VPN", "https_proxy", "http_proxy", "ALL_PROXY"):
        val = os.environ.get(key)
        if val: hints.append(f"{key} is configured")
    try:
        routes = subprocess.run(["ip", "route"], capture_output=True, text=True, timeout=3).stdout
        for line in routes.splitlines():
            if any(x in line.lower() for x in ("tun", "tap", "wg")): hints.append("Possible tunnel interface/route: " + line[:180])
    except Exception: pass
    return {"environment_hints": hints or ["No obvious VPN environment hints detected."],
            "note": "This is an indicator check, not proof that a VPN is connected."}

def local_ports():
    results = []
    for port in PORTS:
        results.append(tcp_check("127.0.0.1", port, 0.35))
    return results

def quick_diagnostics():
    host = ask("Connectivity test host [example.com]: ", "example.com")
    if not valid_host(host): return {"error":"Invalid hostname"}
    return {"target": host, "dns": dns_scan(host), "ping": ping_host(host),
            "https": website_check(host), "common_ports": [tcp_check(host, p, 1.0) for p in (80,443,8080,8443)]}

class TextExtractor(HTMLParser):
    SKIP = {"script", "style", "noscript", "svg"}
    def __init__(self):
        super().__init__(); self.parts=[]; self.skip=0
    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP: self.skip += 1
    def handle_endtag(self, tag):
        if tag in self.SKIP and self.skip: self.skip -= 1
        if tag in ("p","br","div","li","h1","h2","h3","tr"): self.parts.append("\n")
    def handle_data(self, data):
        if not self.skip:
            t = " ".join(data.split())
            if t: self.parts.append(t)

def internal_browser():
    print(paint("\nINTERNAL TEXT BROWSER", "purple", True))
    print("Enter a URL, or type :back to return.")
    while True:
        url = ask("browser> ")
        if url == ":back": return
        if not url: continue
        if "://" not in url: url = "https://" + url
        if not url.startswith(("https://","http://")):
            print(paint("Only HTTP/HTTPS URLs are supported.", "red")); continue
        try:
            req = urllib.request.Request(url, headers={"User-Agent":"Mozilla/5.0 SIR_MKID_SCAN_V1"})
            with urllib.request.urlopen(req, timeout=10) as r:
                raw = r.read(500000)
                content_type = r.headers.get("Content-Type","")
                final_url = r.geturl()
            print(paint(f"\n{final_url}  [{content_type}]", "cyan", True))
            if "html" in content_type.lower() or raw.lstrip().startswith(b"<"):
                parser = TextExtractor(); parser.feed(raw.decode("utf-8","replace"))
                text = "\n".join(parser.parts)
            else:
                text = raw.decode("utf-8","replace")
            print(text[:10000] or "[No readable text]")
            print(paint("\n--- End of page preview (10,000 characters max) ---", "grey"))
        except Exception as e:
            print(paint(f"Browser error: {e}", "red"))

def load_sni_hosts():
    ensure_dirs()
    if not SNI_LIST.exists():
        SNI_LIST.write_text("# One hostname per line. Only test hosts you own or have permission to assess.\nexample.com\n", encoding="utf-8")
    hosts=[]
    for line in SNI_LIST.read_text(encoding="utf-8", errors="ignore").splitlines():
        h=line.strip()
        if h and not h.startswith("#") and valid_host(h) and h not in hosts:
            hosts.append(h)
    return hosts[:MAX_SNI_HOSTS]

def sni_test(host, port=443, timeout=4):
    result={"host":host, "port":port, "tested_at":stamp()}
    start=time.perf_counter()
    try:
        ips=resolve_host(host)
        result["dns"] = ips
        if isinstance(ips, dict): raise OSError(ips["error"])
        ctx=ssl.create_default_context()
        with socket.create_connection((host,port),timeout=timeout) as raw:
            with ctx.wrap_socket(raw,server_hostname=host) as tls:
                cert=tls.getpeercert()
                result.update({
                    "tls":"success", "tls_version":tls.version(),
                    "cipher":tls.cipher()[0] if tls.cipher() else None,
                    "certificate_subject":str(cert.get("subject", ""))[:500],
                    "certificate_issuer":str(cert.get("issuer", ""))[:500],
                    "certificate_not_after":cert.get("notAfter"),
                    "hostname_verified":True
                })
        result["response_ms"]=round((time.perf_counter()-start)*1000,2)
        result["verdict"]="TLS/SNI handshake successful"
    except Exception as e:
        result.update({"tls":"failed","hostname_verified":False,
                       "response_ms":round((time.perf_counter()-start)*1000,2),
                       "verdict":"TLS/SNI test failed","reason":str(e)[:300]})
    return result

def sni_module():
    ensure_dirs()
    hosts=load_sni_hosts()
    print(paint("\nSNI HOST TESTER", "purple", True))
    print(f"Candidate list: {SNI_LIST}")
    print(f"Loaded {len(hosts)} valid unique host(s); maximum per run: {MAX_SNI_HOSTS}.")
    print("Tests standard TLS/SNI handshakes on port 443; it does not create VPN tunnels.")
    if not hosts:
        print(paint("No valid hosts found. Edit the list file and try again.", "yellow")); return
    go=ask("Run tests for this list? (y/n): ").lower()
    if go != "y": return
    results=[]
    start=time.perf_counter()
    with ThreadPoolExecutor(max_workers=10) as pool:
        futures=[pool.submit(sni_test,h) for h in hosts]
        for f in as_completed(futures):
            r=f.result(); results.append(r)
            color="green" if r["tls"]=="success" else "red"
            print(paint(f'{r["host"]:<35} {r["tls"]:<8} {r["response_ms"]:>8} ms',color))
    results.sort(key=lambda x:x["host"])
    elapsed=round(time.perf_counter()-start,2)
    report={"tool":APP,"type":"sni_list_test","created_at":stamp(),"elapsed_seconds":elapsed,
            "tested":len(results),"successful":sum(x["tls"]=="success" for x in results),
            "failed":sum(x["tls"]!="success" for x in results),"results":results}
    print_table(["HOST","TLS","TIME (ms)"], [[r["host"],r["tls"],r["response_ms"]] for r in results])
    print(paint(f"\nCompleted {len(results)} tests in {elapsed}s.", "cyan", True))
    for r in results:
        print(paint("\n"+r["host"],"cyan",True))
        for k,v in r.items():
            if k not in ("host","tested_at"): print(f"  {k}: {v}")
    save_prompt(report, "sni_report")
    return report

def print_table(headers, rows):
    if not rows:
        print(paint("(No results)", "grey")); return
    widths=[min(36,max(len(str(h)), *(len(str(row[i])) for row in rows))) for i,h in enumerate(headers)]
    line="+" + "+".join("-"*(w+2) for w in widths) + "+"
    print(paint(line,"blue"))
    print("| "+" | ".join(paint(str(h).ljust(widths[i]),"cyan",True) for i,h in enumerate(headers))+" |")
    print(paint(line,"blue"))
    for row in rows:
        print("| "+" | ".join(str(row[i])[:widths[i]].ljust(widths[i]) for i in range(len(headers)))+" |")
    print(paint(line,"blue"))

def show_result(title, data):
    print(paint("\n"+title, "purple", True))
    if isinstance(data, list) and data and isinstance(data[0],dict):
        keys=list(data[0].keys())
        print_table(keys, [[str(x.get(k,"")) for k in keys] for x in data])
    elif isinstance(data, dict):
        rows=[[k, json.dumps(v,ensure_ascii=False) if isinstance(v,(dict,list)) else str(v)] for k,v in data.items()]
        print_table(["FIELD","RESULT"],rows)
    else: print(data)
    save_prompt({"tool":APP,"title":title,"created_at":stamp(),"result":data}, "scan_report")

def save_prompt(data, prefix):
    choice=ask("\nSave this report? (y/n): ").lower()
    if choice != "y":
        print(paint("Report not saved.", "grey")); return
    ensure_dirs()
    filename=f"{prefix}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    path=REPORTS/filename
    path.write_text(json.dumps(data,indent=2,ensure_ascii=False,default=str),encoding="utf-8")
    txt=path.with_suffix(".txt")
    txt.write_text(APP+"\n"+json.dumps(data,indent=2,ensure_ascii=False,default=str),encoding="utf-8")
    print(paint(f"Saved JSON and TXT reports:\n{path}\n{txt}", "green", True))

def reports_menu():
    ensure_dirs()
    files=sorted(REPORTS.glob("*"),key=lambda p:p.stat().st_mtime,reverse=True)
    print(paint("\nREPORT ARCHIVE", "purple", True))
    if not files: print("No reports saved yet."); return
    for i,p in enumerate(files[:40],1):
        print(f"{i:>2}. {p.name}  ({p.stat().st_size} bytes)")
    n=ask("Enter report number to preview, or Enter to return: ")
    if n.isdigit() and 1<=int(n)<=min(40,len(files)):
        p=files[int(n)-1]
        print(p.read_text(encoding="utf-8",errors="replace")[:10000])

def edit_sni_list():
    ensure_dirs()
    print(f"\nSNI list file: {SNI_LIST}")
    print("Add one hostname per line. Use only systems you own or are authorized to test.")
    try:
        if "termux" in os.environ.get("PREFIX","").lower():
            subprocess.run(["nano",str(SNI_LIST)])
        else:
            print(SNI_LIST.read_text(encoding="utf-8"))
            ask("Open this file in your preferred editor, then press Enter: ")
    except Exception as e: print(f"Editor could not be opened: {e}")

def run_host_action(title, fn):
    host = get_target()
    if host:
        show_result(title, fn(host))

def menu():
    return [
        ("1","DNS scanner",lambda: run_host_action("DNS SCAN", dns_scan)),
        ("2","Connectivity / ping",lambda: run_host_action("CONNECTIVITY", ping_host)),
        ("3","Website analyzer",lambda: run_host_action("WEBSITE ANALYSIS", website_check)),
        ("4","Public IP information",lambda: show_result("IP INFORMATION",ip_info())),
        ("5","WHOIS lookup",lambda: run_host_action("WHOIS", whois_lookup)),
        ("6","Common-port checks (authorized targets)",port_scan_action),
        ("7","Device information",lambda: show_result("DEVICE INFORMATION",device_info())),
        ("8","VPN indicator check",lambda: show_result("VPN INDICATORS",vpn_info())),
        ("9","Quick diagnostics",lambda: show_result("QUICK DIAGNOSTICS",quick_diagnostics())),
        ("10","Internal browser",internal_browser),
        ("11","SNI tester / detailed reports",sni_module),
        ("12","Edit SNI host list",edit_sni_list),
        ("13","Local port overview",lambda: show_result("LOCAL PORTS",local_ports())),
        ("14","Saved reports",reports_menu),
        ("15","Help / about",help_screen),
    ]

def port_scan_action():
    host=get_target("Authorized target hostname/IP: ")
    if not host: return
    # Guardrail: only loopback/private/link-local targets are accepted.
    try:
        ip=socket.gethostbyname(host)
        import ipaddress
        addr=ipaddress.ip_address(ip)
        if not (addr.is_private or addr.is_loopback or addr.is_link_local):
            print(paint("For safety, port checks are limited to private, loopback or link-local addresses.", "red")); return
    except Exception:
        print(paint("Could not verify target as a private/local address.", "red")); return
    ports=ask("Ports (comma-separated) [22,80,443,8080]: ","22,80,443,8080")
    try: chosen=sorted({int(x.strip()) for x in ports.split(",") if x.strip()})
    except ValueError: print("Invalid port list."); return
    if not chosen or any(p<1 or p>65535 for p in chosen) or len(chosen)>50:
        print("Choose 1-50 valid ports."); return
    results=[tcp_check(host,p) for p in chosen]
    show_result("PORT CHECKS",{"target":host,"results":results})

def help_screen():
    print(paint("\nHELP / ABOUT", "purple", True))
    print("""SIR_MKID SCAN V1 — Termux network diagnostics toolkit

• DNS: resolve hostnames and attempt reverse lookups.
• Connectivity: one-packet ping test.
• Website: HTTP status, final URL, server header and response time.
• IP information: optional public-IP metadata lookup.
• WHOIS: uses the optional system 'whois' command.
• Port checks: limited to private, loopback and link-local targets.
• Device / VPN: local system details and basic VPN indicators.
• Quick diagnostics: combines DNS, ping, HTTPS and common-port checks.
• Internal browser: fetches and displays readable HTTP/HTTPS page text.
• SNI tester: checks TLS handshakes for hosts in ~/.sirmkid_scan/sni_hosts.txt.
• Reports: JSON and TXT, only after you approve saving.

SNI notes:
A successful TLS/SNI handshake means the hostname completed TLS verification.
It does NOT mean a VPN tunnel works, that a host permits proxying, or that a
third-party network permits its use. Only test hosts you own or are authorized
to assess. Candidate-list testing is capped at 100 hosts per run.

All network tests have timeouts. Results depend on connectivity, DNS and
remote-server behavior. This app does not promise internet-wide discovery
or a guaranteed 50-second completion time.""")
    pause()

def main():
    ensure_dirs()
    while True:
        clear(); banner()
        print(paint(" MAIN CONTROL PANEL", "purple", True))
        for key,label,_ in menu():
            print(f" {paint('['+key+']','cyan',True)} {paint(label,'white')}")
        print(f" {paint('[0]','red',True)} Exit")
        choice=ask("\nSIR_MKID@SCAN_V1 $ ")
        if choice=="0":
            print(paint("SIR_MKID SCAN V1 shutting down. Stay safe.", "cyan", True)); break
        actions={k:fn for k,_,fn in menu()}
        if choice in actions:
            try: actions[choice]()
            except KeyboardInterrupt: print("\n"+paint("Operation cancelled.", "yellow"))
            except Exception as e: print(paint(f"Unexpected error: {e}", "red"))
            pause()
        else:
            print(paint("Invalid selection.", "red")); time.sleep(0.8)

if __name__=="__main__":
    try: main()
    except KeyboardInterrupt: print("\nExiting.")

#!/usr/bin/env python3
"""
Network Port Scanner
Author: Nuzhat Atiqua Nafis
Description: Multithreaded port scanner with service detection
Run with no arguments  -> interactive prompts
Run with flags         -> classic command-line mode

Only scan systems you own or have explicit written permission to test.
"""

import argparse
import ipaddress
import os
import socket
import sys
import threading
from datetime import datetime
from queue import Empty, Queue

from pdf_report import generate_pdf_report
import prompts

COMMON_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 6379: "Redis", 8080: "HTTP-ALT",
    8443: "HTTPS-ALT", 27017: "MongoDB",
}
# Services that are risky when exposed -> severity for the PDF report
RISKY = {23: "High", 21: "Medium", 445: "High", 3389: "High",
         6379: "High", 27017: "High", 3306: "Medium", 5432: "Medium"}


def resolve_host(host):
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        return socket.gethostbyname(host)


def grab_banner(host, port, timeout):
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            if port in (80, 8080, 8443, 443):
                s.send(b"HEAD / HTTP/1.0\r\n\r\n")
            data = s.recv(1024).decode("utf-8", errors="ignore").strip()
            return data.splitlines()[0][:80] if data else "N/A"
    except Exception:
        return "N/A"


def scan(host, start, end, threads=100, timeout=1.0, quiet=False):
    ip = resolve_host(host)
    queue, results, lock = Queue(), [], threading.Lock()
    for p in range(start, end + 1):
        queue.put(p)

    def worker():
        while True:
            try:
                port = queue.get_nowait()
            except Empty:
                return
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            try:
                if s.connect_ex((ip, port)) == 0:
                    row = {"port": port, "service": COMMON_SERVICES.get(port, "Unknown"),
                           "banner": grab_banner(ip, port, timeout)}
                    with lock:
                        results.append(row)
                        if not quiet:
                            print(f"  [OPEN] {port:5d} | {row['service']:12s} | {row['banner'][:50]}")
            finally:
                s.close()

    pool = [threading.Thread(target=worker, daemon=True)
            for _ in range(min(threads, end - start + 1))]
    for t in pool:
        t.start()
    for t in pool:
        t.join()
    return ip, sorted(results, key=lambda r: r["port"])


def save_pdf(host, ip, start, end, results, save_path):
    findings = [{
        "type": f"Open port {r['port']} ({r['service']})",
        "severity": RISKY.get(r["port"], "Info"),
        "detail": f"Banner: {r['banner']}",
        "url": f"{ip}:{r['port']}",
    } for r in results]
    generate_pdf_report({
        "tool_name": "Network Port Scanner",
        "target": f"{host} ({ip})",
        "scan_date": datetime.now().isoformat(),
        "extra_meta": [("Port Range:", f"{start}-{end}")],
        "findings": findings,
    }, save_path, "Port Scan Report")
    print(f"\n  PDF saved to: {os.path.abspath(save_path)}\n")


def validate_host(value):
    try:
        resolve_host(value)
    except (socket.gaierror, UnicodeError):
        return f"Cannot resolve host: {value}"
    return None


# -------------------------- INTERACTIVE MODE --------------------------
def interactive_mode():
    prompts.banner("Network Port Scanner  (interactive mode)")
    host = prompts.ask_text("Target IP or hostname", validator=validate_host)
    if not prompts.confirm_authorization(host):
        print("\n  Scan cancelled - only test systems you are authorized to test.\n")
        return

    rng = prompts.ask_text("Port range", default="1-1024",
                           validator=prompts.validate_port_range)
    start, end = map(int, rng.split("-"))
    threads = prompts.ask_int("Number of threads", 100, 1, 500)
    timeout = float(prompts.ask_int("Timeout per port in seconds", 1, 1, 10))

    print(f"\n  Scanning {host} ports {start}-{end} ...\n")
    ip, results = scan(host, start, end, threads, timeout)
    print(f"\n  Scan complete: {len(results)} open port(s) found\n")

    if prompts.ask_yes_no("Save a PDF report?", default=True):
        name = f"portscan_{datetime.now():%Y%m%d_%H%M%S}.pdf"
        save_pdf(host, ip, start, end, results, prompts.ask_save_path(name))


# --------------------------- COMMAND-LINE MODE ------------------------
def cli_mode(argv):
    ap = argparse.ArgumentParser(description="Network Port Scanner")
    ap.add_argument("-t", "--target", required=True)
    ap.add_argument("-p", "--ports", default="1-1024")
    ap.add_argument("--threads", type=int, default=100)
    ap.add_argument("--timeout", type=float, default=1.0)
    ap.add_argument("--pdf", metavar="PATH")
    args = ap.parse_args(argv)

    err = prompts.validate_port_range(args.ports) or validate_host(args.target)
    if err:
        ap.error(err)
    start, end = map(int, args.ports.split("-"))
    ip, results = scan(args.target, start, end, args.threads, args.timeout)
    print(f"\n  Scan complete: {len(results)} open port(s) found\n")
    if args.pdf:
        save_pdf(args.target, ip, start, end, results, args.pdf)


def main():
    if len(sys.argv) == 1:
        interactive_mode()
    else:
        cli_mode(sys.argv[1:])


if __name__ == "__main__":
    main()

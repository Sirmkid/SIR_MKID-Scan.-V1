SIR_MKID SCAN V1

Network Diagnostics & TLS/SNI Intelligence Toolkit

SIR_MKID SCAN V1 is a Python-based network diagnostics application designed for Termux and Android users.

Features

- DNS lookup and reverse DNS
- Network connectivity diagnostics
- Website analysis
- Public IP information
- WHOIS lookup
- Local network port overview
- Device information
- Basic VPN indicators
- Quick diagnostics
- Internal text-based web browser
- TLS/SNI hostname testing
- Detailed JSON and TXT reports
- Interactive, multi-colour terminal interface

Installation

Install the requirements:

pkg update
pkg install python git whois

Clone the repository:

git clone https://github.com/YOUR_USERNAME/SIR-MKID-SCAN.git
cd SIR-MKID-SCAN

Install:

bash install_sir_mkid_scan.sh

Launch:

sir_scan

SNI Testing

Edit your candidate hostname list:

nano ~/.sirmkid_scan/sni_hosts.txt

Run SCAN V1 and select the SNI tester.

The tool checks TLS handshakes, certificate information, DNS resolution and response times.

A successful TLS handshake does not guarantee VPN compatibility.

Reports

Reports are saved locally in:

~/.sirmkid_scan/reports/

Responsible Use

Only test systems and hostnames you own or have permission to assess.

This tool is intended for educational purposes and authorized network diagnostics.

Platform

- Android
- Termux
- Python 3
- kali linux
Project

Created by SIR_MKID

Version: 1.0.0# SIR_MKID-Scan.-V1
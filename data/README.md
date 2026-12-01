# Lab Network Security Telemetry Dataset (2026-11-30)

## 1. Topology & Nodes
- **Gateway / Firewall:** CHR-Router (LAN: 10.0.10.1, DMZ: 10.0.20.1, ATT: 10.0.30.1)
- **Web / SSH Server (DMZ):** Ubuntu-Web (10.0.20.10 - Apache2, DVWA, OpenSSH)
- **Endpoint (LAN):** Windows-10 (10.0.10.20 - Sysmon, Security Audit, Fluent Bit)
- **Attacker (ATT):** Kali Linux (10.0.30.10)
- **Log Collector (Host):** Windows Host (10.0.10.2 - UDP/514)

## 2. Directory Structure
- aw/router/chr_firewall_e1_e6_20261130.log: MikroTik firewall & system syslog
- aw/linux_web/ubuntu_web_ssh_e1_e6_20261130.log: Apache access/error & OpenSSH auth logs
- aw/windows/win10_sysmon_sec_e1_e6_20261130.log: Windows Sysmon & Security Event logs
- labels/attack_timeline.csv: Ground-truth attack timestamps (UTC) and labels

## 3. Attack Scenarios Covered (E1 - E6)
- port_scan: Service discovery scan against DMZ web server
- sqli: SQL Injection on DVWA
- ssh_bruteforce: Dictionary brute-force attack against SSH
- lan_scan_blocked: Unauthorized lateral scan from ATT to LAN (dropped by ATT-LAN-DROP)
- lfi: Local File Inclusion targeting /etc/passwd
- xss: Reflected Cross-Site Scripting on DVWA

# Network-Intrusion-Detection-System-NIDS-Rule-Creation-and-Testing-Lab


# Network-Intrusion-Detection-System-NIDS-Rule-Creation-and-Testing-Lab

This project outlines a fantastic, practical exercise in defensive cybersecurity! I can certainly help you structure a comprehensive GitHub README file for this Network Intrusion Detection System (NIDS) Rule Creation and Testing Lab.

This README will clearly document the project's purpose, setup, and deliverables, making it easy for others to understand and replicate your work.

NIDS Custom Rule Development & Testing Lab

Project Overview

    This repository contains the configuration, custom rules, and documentation for a Network Intrusion Detection System (NIDS) Rule Creation and Testing Lab. The primary goal is to develop and validate a robust set of custom rules for an open-source NIDS engine (Snort or Suricata) to identify and flag common cyber-attacks in a controlled, virtualized environment. This project focuses on defensive security, aiming to improve an organization's Mean Time to Detect (MTTD) threats.

Problem Statement

    Develop and test a robust set of custom rules for a Network Intrusion Detection System (NIDS) to identify and flag common cyber-attacks in real-time, specifically reconnaissance scans, brute-force login attempts, and known malware communication, providing immediate alerts to security analysts for investigation.

Use Case

    A virtualized security lab is created where an open-source NIDS (Snort/Suricata) is deployed to monitor network traffic. The system is configured with custom rules designed to detect specific malicious activities, simulating a realistic enterprise environment focused on threat detection and defense.

Lab Environment & Architecture
    The lab is designed to simulate a small network where attack traffic can be generated and monitored.

Key Modules
    Virtual Lab Environment: Kali Linux (for attack generation) and/or Ubuntu Server (for NIDS deployment/target services).

NIDS Engine: Snort or Suricata.

Target Services: Services like SSH and FTP for brute-force testing.

Alert Logging: NIDS output (e.g., Fast/Unified2 logs) and a mechanism for alert verification (e.g., a simple log viewer or a SIEM-like tool).

Tools & Technologies Used
    Category	                           Tool / Technology	                              Purpose
  NIDS Engine	                          Snort	                                    Core Intrusion Detection System
  Operating System	                      Kali Linux, Ubuntu Server	                Attacker and NIDS hosts
  Virtualization	                      VirtualBox, VMware                        Hosting the virtual lab environment
  Attack & Testing	                      Nmap, Hydra, Metasploit Framework     	Simulating malicious traffic and attacks
  Analysis	                              Wireshark, Bash/Python	                Traffic capture and analysis

Custom Ruleset (local.rules)
The custom ruleset, contained in local.rules, is designed to detect the following attack types.

Note: The variable $HOME_NET must be correctly defined in the NIDS configuration to represent the internal network range being protected.

1. Reconnaissance Scans (Nmap)

Rule Name                Purpose                                          Protocol                Signature Details
ICMP Test       Baseline connectivity test                                   ICMP             Simple ICMP request/reply.
SYN Scan        Detects an aggressive Nmap TCP SYN scan (half-open scan).    TCP              flags:S; flow:stateless;
FIN Scan        Detects a stealthy Nmap TCP FIN scan.                        TCP              flags:F; flow:stateless;
Xmas Scan       Detects a highly stealthy Nmap TCP Xmas Tree scan.,          TCP              flags:FPU; flow:stateless;

2. Brute-Force Attempts

    These rules use the detection_filter option to track repeated connection attempts from a single source IP address over a short period.SSH Brute-Force: Alerts if a single source attempts $\mathbf{5}$ established connections to TCP port $\mathbf{22}$ (SSH) within $\mathbf{60}$ seconds.FTP Brute-Force: Alerts if a single source attempts $\mathbf{5}$ connections to TCP port $\mathbf{21}$ (FTP) within $\mathbf{60}$ seconds.

3. Malware Command & Control (C2)

    These rules are designed to detect basic, known signatures of malware "beacons" or check-ins to an external server.

C2 Host Detection: Alerts on HTTP traffic where the host header matches a known malicious domain (e.g., malicious-c2-server.com).

C2 URI Detection: Alerts on HTTP traffic containing a known malicious URI path (e.g., /ping), often used as a simple beacon.

Code snippet:

    # Example Custom Rules (See local.rules for the full set)
alert icmp any any -> $HOME_NET any (msg:"ICMP test"; sid:1000000; rev:1;)
alert tcp any any -> $HOME_NET 22 (msg:"SSH Brute-Force Attempt Detected"; flow:to_server,established; detection_filter:track by_src, count 5, seconds 60; sid:1000004; rev:1;)
alert tcp any any -> $HOME_NET 80 (msg:"Malware C2 HTTP Host detected"; content:"malicious-c2-server.com"; http_header; sid:1000006; rev:2;)


Getting Started

1. Setup the Virtual Environment

Download and install a Virtualization software (VirtualBox or VMware).

Create at least two VMs:

NIDS/Target Server: Ubuntu Server or a similar minimal Linux distro. This will host the NIDS engine and target services (SSH, FTP).

Attacker Machine: Kali Linux. This will be used to generate attack traffic.

Configure the VMs to communicate on an Internal Network (Host-Only or Internal Network setting in your hypervisor).


2. Install and Configure the NIDS

(i) Install your chosen NIDS engine (Snort or Suricata) on the Target/NIDS server:

# Example for Snort on Ubuntu
sudo apt update
sudo apt install snort

(ii) Configure the NIDS engine's main configuration file (e.g., snort.conf or suricata.yaml), ensuring:

The $HOME_NET variable is set to the correct IP range of your protected network (e.g., 192.168.1.0/24).

The path to the custom rules file (local.rules) is correctly included.

(iii) Deploy the Custom Rules

Copy the provided local.rules file into the appropriate rules directory for your NIDS (e.g., /etc/snort/rules/ or /etc/suricata/rules/).

Restart the NIDS service to load the new rules.


Testing and Verification (Attack Simulation)

    Use the Attacker VM (Kali Linux) to execute the following commands and verify that the NIDS server generates the corresponding alerts.

Attack Type          Command Used (Example)                                                  Verification Goal
Nmap SYN Scan        nmap -sS [Target_IP]                                                    NIDS should log SID:1000001.
Nmap Xmas Scan       nmap -sX [Target_IP]                                                    NIDS should log SID:1000003.
SSH Brute-Force      hydra -l user -P rockyou.txt ssh://[Target_IP]                          NIDS should log SID:1000004.
Malware C2 Beacon    Use a tool like curl to generate specific HTTP traffic                  NIDS should log SID:1000006 and/or SID:1000007.


Final Deliverables

/vm-config/: Directory containing setup notes and configuration files for the virtual machines.

/nids-config/: Contains the customized NIDS configuration files (e.g., snort.conf, suricata.yaml).

/rules/: Contains the final, tested custom ruleset (local.rules).

Project_Report.pdf: A detailed report including:

Setup steps and commands used.

Screenshots of the commands used to generate attacks.

Screenshots of the resulting NIDS alerts for each custom rule.

Analysis of rule performance (e.g., false positives/negatives if applicable).

README.md: This document, providing an overview of the entire lab.



Rules:

# $Id: local.rules,v 1.11 2004/07/23 20:15:44 bmc Exp $
# ----------------
# LOCAL RULES
# ----------------
# This file intentionally does not come with signatures.  Put your local
# additions here.
# LOCAL RULES

# ICMP Rule
alert icmp any any -> $HOME_NET any (msg:"ICMP test"; sid:1000000; rev:1;)

# Nmap SYN Scan Rule
alert tcp any any -> $HOME_NET any (msg:"Nmap SYN Scan"; flags:S; flow:stateless; sid:1000001; rev:1;)

# Nmap FIN Scan Rule
alert tcp any any -> $HOME_NET any (msg:"Nmap FIN Scan"; flags:F; flow:stateless; sid:1000002; rev:1;)

# Nmap Xmas Scan Rule
alert tcp any any -> $HOME_NET any (msg:"Nmap Xmas Scan"; flags:FPU; flow:stateless; sid:1000003; rev:1;)

#SSH_BruteForce_rule

alert tcp any any -> $HOME_NET 22 (msg:"SSH Brute-Force Attempt Detected"; flow:to_server,established; detection_filter:track by_src, count 5, seconds 60; sid:1000004; rev:1;)

#FTP_BruteForce_rule

alert tcp any any -> $HOME_NET 21 (msg:"FTP Brute-Force Attempt Detected"; \
detection_filter:track by_src, count 5, seconds 60; sid:1000005; rev:2;)

# Malware - Beacon URI detection
alert tcp any any -> $HOME_NET 80 (msg:"Malware C2 HTTP Host detected"; \
content:"malicious-c2-server.com"; http_header; sid:1000006; rev:2;)

# Malware - Beacon URI detection
alert tcp any any -> $HOME_NET 80 (msg:"Malware C2 Beacon URI detected"; \
content:"/ping"; http_uri; sid:1000007; rev:2;)

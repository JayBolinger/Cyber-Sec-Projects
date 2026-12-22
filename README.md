# Cybersecurity Projects

Hands-on security work by Jay Bolinger, CompTIA Security+ certified. Each project below links to its write-up, report, or code in this repository. Newest first.

## Home SOC lab

*March 2026*

Splunk Enterprise and Sysmon running on my own Windows 11 machine, with ten detection rules mapped to MITRE ATT&CK, scheduled alerts, and a SOC dashboard. The write-up covers the log ingestion setup, the SPL behind every rule, and the problems I solved getting clean data in.

**Tools:** Splunk, Sysmon, SPL, MITRE ATT&CK

[Read the write-up](home-soc-lab/README.md)

## Hash-based malware scanner

*October 2025*

A Python script that hashes every file in the folders you point it at (MD5, SHA1, and SHA256) and checks each hash against a public database of known malware, then alerts and logs any match. It is the starting point for Porchlight, the Windows endpoint security suite I am building now.

**Tools:** Python, hashlib

[mal_scan_v1.py](mal_scan_v1.py) and its [setup notes](Read_Me.txt)

## Red team and blue team capstone

*September 2025, Fullstack Academy*

With two teammates, I planted a backdoor on a Linux server that came back after every reboot. Then we switched sides to find it, remove it, and lock the server down.

**Tools:** msfvenom, Metasploit, systemd, UFW

[Project report (PDF)](Blue%20Team-Red%20Team%20Project.pdf) and the [persistence script](Linux%20Daemon%20Persistence%20Script) from the red team side, written for an isolated lab network

## Network penetration test

*September 2025, Fullstack Academy*

Broke into all four machines on a lab network, starting with a web form that would run any command I typed and ending with administrator access on both Windows hosts.

**Tools:** Nmap, Metasploit, PsExec

[Penetration test report (PDF)](Fullstack%20Academy%20Career%20Sim%203%20Penetration%20Test%20Report%20Sensitive%20Information%20Collection%20and%20Privilege%20Escalation.pdf)

## Find me elsewhere

- [LinkedIn](https://www.linkedin.com/in/matthew-bolinger-b92283320)
- [CompTIA Security+ badge on Credly](https://www.credly.com/badges/7de06d3b-7f36-4820-af7d-501581873cf9/public_url)

Code in this repository is released under the MIT License. See [LICENSE.txt](LICENSE.txt).

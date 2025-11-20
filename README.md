# Mini SOC – SSH Brute Force Detector

This project is a simple, educational **mini SOC (Security Operations Center)** tool built with Python.  
It scans SSH authentication logs, detects suspicious login activity (e.g. brute force attempts) and stores alerts in a separate log file.

> Built as a learning project to combine **Python, Linux, log analysis and cybersecurity fundamentals**.

---

## 🧠 What it does

- Parses SSH authentication logs (`auth.log` / `journalctl` output).
- Extracts failed login attempts and groups them by IP address.
- Detects IPs with too many failed attempts within a time window (e.g. 3 failures in 5 minutes).
- Prints suspicious activity to the console.
- Saves alerts to a dedicated `alerts.log` file.

---

## 🛠 Tech Stack

- **Python 3**
- Standard library only (`re`, `datetime`, `pathlib`)
- Linux log files (`journalctl` or `/var/log/auth.log`)

---

## 📂 Project structure

```text
mini-soc-helmut/
├── data/
│   ├── auth.log       # Input log file (example or real system log)
│   └── alerts.log     # Output: detected alerts
├── src/
│   └── monitor.py     # Main detection script
└── README.md

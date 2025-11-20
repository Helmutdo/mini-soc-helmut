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
```

## 🚀 Getting started

### 1. Clone the repository

```bash
git clone https://github.com/helmutdo/mini-soc-helmut.git
cd mini-soc-helmut
````

### 2. Create and activate a virtual environment

```bash
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
```

### 3. Create a sample log file (optional for testing)

```bash
mkdir -p data

cat > data/auth.log << 'EOF'
Jan 12 10:01:23 myhost sshd[12345]: Failed password for invalid user admin from 192.168.1.10 port 54321 ssh2
Jan 12 10:02:10 myhost sshd[12346]: Failed password for root from 192.168.1.10 port 54322 ssh2
Jan 12 10:02:55 myhost sshd[12347]: Failed password for root from 192.168.1.10 port 54323 ssh2
Jan 12 10:04:01 myhost sshd[12348]: Failed password for invalid user test from 10.0.0.5 port 51111 ssh2
EOF
```

### 4. Run the monitor

From the `src/` folder:

```bash
cd src
python monitor.py
```

You should see output similar to:

```text
[i] Total failed attempts parsed: 4

[!] Suspicious activity detected:
 - IP 192.168.1.10 with 3 failed attempts within 5 minutes (last at 2025-01-12T10:02:55)
[i] Alerts saved to ../data/alerts.log
```

And in `data/alerts.log`:

```text
[ALERT] 2025-01-12T10:02:55 - 192.168.1.10 - 3 failed attempts
```

---

## 🔍 Using real system logs (Linux)

On a Linux system with `systemd`, you can export SSH authentication logs via `journalctl`:

```bash
sudo journalctl -u sshd -n 2000 > data/auth.log
```

Then run:

```bash
cd src
python monitor.py
```

If bots or external actors have been probing SSH, you may see real suspicious IPs.

> ⚠️ This project is for educational purposes only and should not be considered a production-ready security solution.

---

## ⚙️ Configuration

You can tweak detection behavior by editing `monitor.py`:

```python
WINDOW_MINUTES = 5   # Time window for counting failed attempts
THRESHOLD = 3        # Minimum failed attempts to trigger an alert
```

---

## 🧭 Roadmap / ideas

* Store alerts in PostgreSQL for historical analysis.
* Add a `--watch` mode to monitor logs continuously.
* Dockerize the project for easy deployment.
* Build a small web dashboard to visualize suspicious IPs.
* Extend support for other services (web server logs, application logs, etc.).

---

## 👨‍💻 Author

Project created by **Helmut Schweitzer** as part of his learning path in:

* Python backend development
* Linux and log analysis
* Cybersecurity fundamentals

Feel free to open issues or suggestions if you want to collaborate or extend it.






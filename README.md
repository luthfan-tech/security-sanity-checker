# Security Sanity Checker CLI

A lightweight Python command-line tool for basic security sanity checks: password strength validation, secret pattern scanning, URL risk checks, and failed login log parsing.

---

## Features

- **Password Checker (`password`)** — Checks length (< 8 characters), common weak passwords, uppercase, lowercase, digits, and special characters, returning `WEAK`, `MEDIUM`, or `STRONG`.
- **Secret Scanner (`secrets`)** — Scans text or `.env` files with regex rules for generic secret/key assignments, AWS Access Key IDs, and private key headers (truncates match snippets for display).
- **URL Risk Inspector (`url`)** — Flags raw IP hostnames, known URL shorteners (`bit.ly`, `tinyurl.com`, etc.), high-risk TLDs (`.xyz`, `.top`, `.zip`, `.work`, `.click`, `.loan`), and excessive subdomains, returning `LOW`, `MEDIUM`, or `HIGH` risk.
- **Log Anomaly Parser (`logs`)** — Counts failed SSH/login attempts per source IP and flags IPs meeting or exceeding a configurable threshold (default: `3`).
- **JSON & CSV Reporting** — Prints results to stdout or writes them to a file (`-o` / `--output`) in `json` (default) or `csv` format.

---

## Tech Stack

- **Python 3** (standard library only: `argparse`, `json`, `csv`, `sys`, `io`, `re`, `urllib.parse`, `collections`)
- **Dependencies:** None (no `pip install` or external packages required)

---

## Setup & Run

1. Clone the repository:
   ```bash
   git clone https://github.com/luthfan-tech/security-sanity-checker.git
   cd security-sanity-checker
   ```
2. Verify Python 3 is installed (`python --version`), then run any subcommand directly:

### Usage Examples

**1. Check Password Strength**
```bash
python main.py password -p "admin123" --format json
```

**2. Scan a File for Exposed Secrets**
```bash
python main.py secrets -f sample_data/sample.env -o report.json
```

**3. Analyze a URL for Risk Indicators**
```bash
python main.py url -u "http://bit.ly/3xYz12"
```

**4. Parse Logs for Failed Login Attempts**
```bash
python main.py logs -f sample_data/auth.log -t 2 --format csv
```

**View CLI Help**
```bash
python main.py --help
```

---

## Project Structure

```text
security-sanity-checker/
├── main.py                  # CLI entry point (argparse + JSON/CSV export)
├── checks/
│   ├── __init__.py          # Package exports
│   ├── passwords.py         # Password strength checks
│   ├── secrets.py           # Regex-based secret scanner
│   ├── urls.py              # URL heuristic risk checks
│   └── logs.py              # Failed login log parser
├── sample_data/
│   ├── sample.env           # Dummy sample file for testing secret scanning
│   └── auth.log             # Sample syslog lines for testing log parsing
├── .gitignore               # Ignores Python cache, venv, reports, and OS/editor files
└── README.md                # Project documentation
```

---

## Screenshots / Demo

<!-- TODO: Replace placeholders with terminal screenshots or a short demo GIF -->

- **CLI Help & Commands:** `![CLI Usage](path/to/screenshot-cli.png)`
- **JSON / CSV Output Example:** `![Report Output](path/to/screenshot-output.png)`

# AI SSH Config Auditor

![License](https://img.shields.io/badge/license-MIT-blue.svg)

## Description
The AI SSH Config Auditor parses an `sshd_config` file to identify insecure SSH settings (like `PermitRootLogin yes` or `PasswordAuthentication yes`). It leverages OpenAI to generate a hardened configuration snippet and explain the risks of the current setup.

## Features
- **Config Parsing:** Reads key-value pairs from `sshd_config` files.
- **Baseline Checks:** Checks for root login, password auth, and X11 forwarding.
- **AI Remediation:** Provides a secure, drop-in replacement configuration using AI.

## Setup
1. `pip install -r requirements.txt`
2. Set your `OPENAI_API_KEY` in your environment.

## Usage
Run the auditor against your SSH configuration file (or a mock file):
```bash
python src/ssh_auditor.py --config /path/to/sshd_config
```

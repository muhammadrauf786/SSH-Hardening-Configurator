# Product Requirements Document (PRD)

**Project Title:** AI SSH Config Auditor
**Category:** Python - AI Security & Privacy Tools
**Target Audience:** SysAdmins, DevOps Engineers.

## 1. Executive Summary & Objective
The AI SSH Config Auditor parses an `sshd_config` file to detect insecure SSH daemon settings (e.g., `PermitRootLogin yes`, `PasswordAuthentication yes`, missing timeout configurations). It utilizes an LLM to generate a secure configuration snippet and explains why the current settings leave the server vulnerable to attacks like brute-forcing.

## 2. Core Features & Capabilities
- **Config Parsing:** Reads key-value pairs from `sshd_config`, handling comments and whitespace.
- **Vulnerability Checks:** Flags common misconfigurations against a strict security baseline.
- **AI Remediation:** Asks OpenAI to produce a hardened snippet that enforces best practices (keys-only authentication, disabled root login).
- **Reporting:** Structured JSON output.

## 3. Technical Specifications & Architecture
- **Language:** Python 3.9+
- **Key Libraries:** `openai`, `argparse`, `json`

### 3.1 Required Directory Structure
```text
SSH_Hardening_Configurator/
├── SSH_Hardening_Configurator_PRD.md
├── README.md
├── requirements.txt
├── .gitignore
├── LICENSE
├── src/
│   └── ssh_auditor.py
└── tests/
    └── test_ssh_auditor.py
```

## 4. Organic Git & Anti-Bot Strategy
- **README Style:** Server Hardening focus.
- **Commit Strategy (Backdating Script):**
  - **Commit 1:** Message: `Initial setup for SSH config auditor`.
  - **Commit 2:** Message: `Add SSHD config parsing and baseline security rules`.
  - **Commit 3:** Message: `Integrate LLM hardened config generation`.

## 5. Security & Edge Cases
- **Non-Destructive:** The tool must only audit and recommend changes; it must never automatically rewrite `/etc/ssh/sshd_config` without explicit human intervention to prevent locking out the admin.

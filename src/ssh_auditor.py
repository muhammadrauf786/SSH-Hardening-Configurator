import argparse
import json
import os
import sys

try:
    import openai
except ImportError:
    openai = None

def parse_sshd_config(filepath: str) -> dict:
    config = {}
    try:
        with open(filepath, 'r') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                parts = line.split(maxsplit=1)
                if len(parts) == 2:
                    config[parts[0].lower()] = parts[1]
    except Exception as e:
        print(f"Error reading {filepath}: {e}")
        sys.exit(1)
    return config

def audit_config(config: dict) -> list:
    findings = []
    
    if config.get('permitrootlogin', '').lower() == 'yes':
        findings.append("PermitRootLogin is set to 'yes'. This allows direct root access.")
        
    if config.get('passwordauthentication', '').lower() == 'yes':
        findings.append("PasswordAuthentication is set to 'yes'. Vulnerable to brute-force attacks. Use keys instead.")
        
    if config.get('x11forwarding', '').lower() == 'yes':
        findings.append("X11Forwarding is enabled. Can be abused for keystroke logging if compromised.")
        
    if 'clientaliveinterval' not in config:
        findings.append("ClientAliveInterval is missing. Idle sessions won't timeout securely.")

    return findings

def ai_hardening_snippet(findings: list, config: dict) -> str:
    if not openai:
        return "OpenAI not installed. Snippet skipped."
        
    api_key = os.getenv("OPENAI_API_KEY")
    if not api_key:
        return "OPENAI_API_KEY not set. Snippet skipped."

    openai.api_key = api_key
    
    prompt = f"""You are a Linux System Administrator.
I audited an sshd_config file and found the following issues:
{', '.join(findings)}

Please provide a securely hardened `sshd_config` snippet addressing these specific issues. Provide ONLY the config snippet lines, no markdown wrappers.
"""
    
    try:
        completion = openai.chat.completions.create(
            model="gpt-3.5-turbo",
            messages=[
                {"role": "system", "content": "You are a Linux security expert."},
                {"role": "user", "content": prompt}
            ],
            max_tokens=150
        )
        return completion.choices[0].message.content.strip()
    except Exception as e:
        return f"AI Error: {str(e)}"

def main():
    parser = argparse.ArgumentParser(description="AI SSH Config Auditor")
    parser.add_argument("--config", type=str, required=True, help="Path to sshd_config file")
    args = parser.parse_args()

    print(f"[*] Parsing SSH configuration: {args.config}...")
    config = parse_sshd_config(args.config)
    
    findings = audit_config(config)
    
    if not findings:
        print("[+] Configuration looks secure based on baseline checks.")
        sys.exit(0)
        
    print(f"[!] Found {len(findings)} insecure settings. Generating AI Hardened snippet...")
    snippet = ai_hardening_snippet(findings, config)
    
    report = {
        "file": args.config,
        "vulnerabilities": findings,
        "ai_hardened_snippet": snippet
    }
    
    print("\n--- SSH Security Audit Report ---")
    print(json.dumps(report, indent=2))

if __name__ == "__main__":
    main()

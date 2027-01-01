import argparse
import json
import os
import sys

try:
    import openai
except ImportError:
    openai = None

def parse_sshd_config(filepath: str) -> dict:
    """Parse the global section of an sshd_config file.

    Follows OpenSSH semantics for the directives this tool checks:
    keywords are case-insensitive, "keyword value" and "keyword=value"
    are both accepted, and the first value obtained for a keyword is
    the one sshd uses, so later duplicates do not override it.
    Directives after a Match line apply only to matching connections,
    not globally, so they are not collected as global settings.
    Include files are not followed.
    """
    config = {}
    try:
        with open(filepath, 'r') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                if '=' in line:
                    keyword, _, value = line.partition('=')
                    keyword = keyword.strip()
                    value = value.strip()
                    # "keyword value = ..." is not equals syntax; only a
                    # single keyword before the '=' counts.
                    if not keyword or len(keyword.split()) != 1:
                        keyword, value = '', ''
                else:
                    parts = line.split(maxsplit=1)
                    keyword = parts[0]
                    value = parts[1].strip() if len(parts) == 2 else ''
                if not keyword:
                    continue
                keyword = keyword.lower()
                if keyword == 'match':
                    break
                if keyword not in config:
                    config[keyword] = value
    except Exception as e:
        print(f"Error reading {filepath}: {e}")
        sys.exit(1)
    return config

def _first_token(value: str) -> str:
    parts = value.split()
    return parts[0].lower() if parts else ''

def audit_config(config: dict) -> list:
    findings = []

    # OpenSSH default for PermitRootLogin is prohibit-password, so a
    # missing directive is not flagged; only an explicit yes is.
    if _first_token(config.get('permitrootlogin', '')) == 'yes':
        findings.append("PermitRootLogin is set to 'yes'. This allows direct root access.")

    # OpenSSH default for PasswordAuthentication is yes, so a missing
    # directive leaves password logins enabled.
    password_auth = _first_token(config.get('passwordauthentication', ''))
    if password_auth == 'yes':
        findings.append("PasswordAuthentication is set to 'yes'. Vulnerable to brute-force attacks. Use keys instead.")
    elif 'passwordauthentication' not in config:
        findings.append("PasswordAuthentication is missing, so the OpenSSH default 'yes' applies. Vulnerable to brute-force attacks. Use keys instead.")

    # OpenSSH default for X11Forwarding is no.
    if _first_token(config.get('x11forwarding', '')) == 'yes':
        findings.append("X11Forwarding is enabled. Can be abused for keystroke logging if compromised.")

    # OpenSSH default for ClientAliveInterval is 0, which disables the
    # idle timeout, so missing, zero, negative and non-numeric values
    # all leave idle sessions open.
    if 'clientaliveinterval' not in config:
        findings.append("ClientAliveInterval is missing. Idle sessions won't timeout securely.")
    else:
        raw_interval = _first_token(config['clientaliveinterval'])
        try:
            interval = int(raw_interval)
        except ValueError:
            interval = 0
        if interval <= 0:
            findings.append("ClientAliveInterval is not a positive number of seconds. Idle sessions won't timeout securely.")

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
        choices = getattr(completion, "choices", None) or []
        content = choices[0].message.content if choices else None
        if not content:
            return "AI returned no snippet. Snippet skipped."
        return content.strip()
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
    # Non-zero so scripts and pipelines can gate on findings.
    sys.exit(1)

if __name__ == "__main__":
    main()

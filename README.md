# SSH Hardening Configurator: Four Check sshd_config Sketch

A small Python scanner that reads one sshd_config file, flags three insecure yes settings (including the PasswordAuthentication default when the directive is missing) and a missing or non-positive idle interval, and asks a model for a hardened snippet.

Full write-up: https://muhammadrauf.com/ssh-hardening-checker-python-sshd-config-audit/

## Honest scope, read first

This is not a full SSH audit. The complete checks are PermitRootLogin yes, PasswordAuthentication yes or missing (the OpenSSH default is yes), X11Forwarding yes, and ClientAliveInterval missing or not a positive number of seconds. The parser follows OpenSSH semantics for these directives: keywords are case-insensitive, "keyword value" and "keyword=value" are both read, the first value obtained for a keyword wins over later duplicates, and directives inside a Match block are conditional, not global, so they are not collected. Include files are still never opened, so drop-in configs can change the effective settings unseen. KbdInteractiveAuthentication yes, PermitEmptyPasswords yes, forwarding yes, and MaxAuthTries 100 still read secure. A very large ClientAliveInterval is accepted. Findings exit 1 and a clean result exits 0, so scripts can gate on it. The model receives only finding sentences, the config is unused, and the snippet is not syntax checked. Live model behaviour was not verified; an empty model reply is reported as no snippet instead of crashing.

## Features

- sshd_config parsing with comments, equals syntax, first value wins, and Match blocks kept out of the global settings
- Four baseline checks: root login, password auth (including its default), X11 forwarding, idle interval present and positive
- Exit code 1 when findings exist, 0 when clean
- AI hardened snippet suggestion for flagged settings
- Honest degradation when the model package, key, or reply is missing
- Seven unit tests covering the checks and parser semantics

## Installation

```bash
git clone https://github.com/muhammadrauf786/SSH-Hardening-Configurator.git
cd SSH-Hardening-Configurator
pip install -r requirements.txt
python src/ssh_auditor.py --config sshd_config.copy
```

Run against a copy only. Set OPENAI_API_KEY only if you accept the prompt behaviour above. Python 3.9 or newer. Never paste a model snippet into a live config without syntax checking, effective config comparison, and a second session test.

## Testing

```bash
python -m unittest discover -s tests -v
```

Seven tests pass, covering equals syntax, first value wins in both orders, Match blocks not counting as global, the missing PasswordAuthentication default, non-positive interval values, and a clean config. The CLI was also run directly: findings exit 1, a clean config exits 0.

## Limitations

- Four checks only; other directives such as KbdInteractiveAuthentication and PermitEmptyPasswords are not checked
- Include files and drop-ins are not followed, so the effective config can differ
- No severity levels or line evidence in findings
- Model snippet ungrounded in the config and not syntax checked
- Banner lines before JSON output

## Contributing

See CONTRIBUTING.md. sshd parsing semantics and effective config auditing come before new checks.

## License

MIT License. See the `LICENSE` file for details. Copyright holder Shahzad Sial as stated in that file.

Maintainer: Muhammad Rauf. Related AI automation work: https://muhammadrauf.com/ai-solutions/

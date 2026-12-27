# SSH Hardening Configurator: Four Check sshd_config Sketch

A small Python scanner that reads one sshd_config file, flags three explicit yes settings and a missing idle interval, and asks a model for a hardened snippet.

Full write-up: https://muhammadrauf.com/ssh-hardening-checker-python-sshd-config-audit/

## Honest scope, read first

Verified on 2026-12-27: this is not an SSH audit. The complete checks are PermitRootLogin yes, PasswordAuthentication yes, X11Forwarding yes, and ClientAliveInterval missing. OpenSSH first value wins is inverted by the parser, so yes then no reads secure and no then yes is flagged. Equals syntax is invisible. Include files are never opened and Match blocks are flattened into global settings. An empty file reports only the missing interval, defaults are not modelled. KbdInteractiveAuthentication yes, PermitEmptyPasswords yes, forwarding yes, and MaxAuthTries 100 all read secure. ClientAliveInterval 0, abc, or 999999 is accepted. Findings and secure results both exit zero. The model receives only finding sentences, the config is unused, and the snippet is not syntax checked. Live model behaviour was not verified; fake replies forced empty choices and empty content.

## Features

- sshd_config line parsing with comments and whitespace
- Four baseline checks: root login, password auth, X11 forwarding, idle interval presence
- AI hardened snippet suggestion for flagged settings
- Honest degradation when the model package or key is missing
- One unit test covering root, password, and missing interval findings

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

One test passes. Probes on 2026-12-27 verified duplicate order inversion, equals syntax missed, Include not followed, Match flattening, empty file defaults missed, keyboard interactive passwords passing, invalid interval values accepted, and findings exiting zero.

## Limitations

- Four checks only, defaults and drop-ins not modelled
- First value, equals syntax, Include, and Match semantics not handled
- No value validation, severity, evidence, or pipeline exit codes
- Model snippet ungrounded in the config and not syntax checked
- Banner lines before JSON output

## Contributing

See CONTRIBUTING.md. sshd parsing semantics and effective config auditing come before new checks.

## License

MIT License. See the `LICENSE` file for details. Copyright holder Shahzad Sial as stated in that file.

Maintainer: Muhammad Rauf. Related AI automation work: https://muhammadrauf.com/ai-solutions/

# Contributing

Thanks for your interest in the SSH Hardening Configurator.

## Setup

- Python 3.9 or newer
- pip install -r requirements.txt
- python -m unittest discover -s tests -v

## Process

- Open an issue first for parser or baseline changes.
- sshd semantics and effective config auditing come before new checks.
- Never commit real server configs, synthetic copies only.
- Add tests with duplicate, equals, Include, and Match shapes.

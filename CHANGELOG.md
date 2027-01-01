# Changelog

## [0.1.1] - 2027-01-02

### Fixed

- Parser now follows OpenSSH semantics for the checked directives: equals syntax is read, the first value obtained wins over later duplicates, and Match block directives are no longer treated as global settings
- Missing PasswordAuthentication is flagged, because the OpenSSH default is yes
- ClientAliveInterval must be a positive number of seconds; 0, negative and non-numeric values are flagged
- Findings exit 1 and a clean result exits 0, so scripts can gate on the result
- An empty model reply is reported as no snippet instead of crashing
- Tests expanded from one to seven, covering parser semantics and defaults

## [0.1.0] - 2026-12-27

Initial public release, published 2026-12-27.

Repository created: 2026-08-02. First commit committer date: 2025-07-28, which predates repository creation. It is labelled here for honesty, not as the release date.

### Added

- SSH hardening checker: sshd_config parsing, four baseline checks, AI snippet notes
- Honest scope in README: duplicate order inversion, equals syntax and Include missed
- Professional README and community files

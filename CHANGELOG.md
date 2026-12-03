# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Add `secrets-precommit`: a stdlib-only Go secret detector with ten RE2 rules, JSON team rules, entropy checks, allowlists, a CLI with stable exit codes and output that never prints a full secret.
- Add the `skill/secrets-precommit/` Agent Skill (lite): `SKILL.md`, rule and configuration references and a standalone Python scanner that needs no Go toolchain.
- Initial project structure from the factory utility template.

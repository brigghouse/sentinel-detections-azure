# Security policy

## Scope

This repository contains detection rules, test tooling and infrastructure templates. It does not run a service. Relevant reports include:

- a rule that can be bypassed in a way not listed in its runbook's "False positives" or "Not covered" notes;
- a template that deploys something less secure than its comments claim (for example broader RBAC or network access);
- a secret or tenant-specific identifier committed by mistake;
- a CI weakness (an unpinned action, excessive token permissions, an unverified download).

## Reporting

Please use GitHub's private vulnerability reporting for this repository (Security tab > "Report a vulnerability"). Do not open a public issue for a bypass or a leaked secret. I aim to acknowledge reports within 7 days.

## Practices in this repository

- No secrets are stored here. The Teams webhook URL is read from Key Vault at deployment (`az.getSecret()`), stored by the Logic App as a SecureString parameter, and hidden in run history. Sample data uses documentation IP ranges (RFC 5737) and the fictional `contoso` domain.
- CI runs with `contents: read`, pins every action to a full commit SHA, verifies SHA-256 checksums of downloaded tools, pins the emulator image by digest, and scans history with gitleaks. Dependabot proposes updates to actions, Python and NuGet dependencies.
- Nothing in CI has Azure credentials or deploys anything.

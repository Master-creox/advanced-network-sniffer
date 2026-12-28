# Security Policy

This advanced network sniffer is a learning and defensive-analysis tool: real-time packet analysis, DNS inspection, and automated reporting for networks you are authorized to monitor.

## Authorized use only

- Run this tool **only** on your own devices and networks, or on networks where you have explicit written permission from the owner.
- Capturing other people's traffic without permission may be illegal and is not supported by this project.
- Packet captures can contain private data. Store them securely, share only redacted samples, and delete captures you no longer need.

## Reporting a vulnerability

If you find a security issue in this repository:

1. Please do **not** open a public issue with exploit details or real packet captures containing private data.
2. Contact the maintainer privately through GitHub first, with a short description and reproduction steps using your own test network.
3. Give the maintainer reasonable time to fix the issue before disclosing it publicly.

## Secrets

Never commit real API keys, tokens, passwords, or private capture files. Use environment variables for secrets and keep captures out of git.

## Supported versions

Only the latest code on the `main` branch is supported.

# vietnam_botnet_deploy

## Notice

This repository appears to contain source code associated with a botnet control stack, including command-and-control components, bot code, loaders, and Android scanning utilities.

This README is intentionally written for documentation, malware analysis, and incident response context only. It does not include deployment steps, operating instructions, attack commands, or infrastructure guidance.

If you publish this repository on GitHub, treat it as a research archive. Do not present it as a usable tool, and do not include running services, credentials, active domains, payload hosting details, or build-and-deploy instructions.

## Repository Purpose

The codebase is useful as a reference sample for:

- reverse engineering practice
- malware behavior analysis
- detection engineering
- threat intelligence enrichment
- secure handling and lab-based research

It should only be handled in an isolated environment by people who understand the legal and security risks of working with malicious code.

## High-Level Structure

- `api/`: Go-based HTTP API layer used to expose control endpoints
- `cnc/`: command-and-control server code and related support files
- `bot/`: bot payload source code, including attack and networking modules
- `loader/`: loader components for propagation or payload delivery
- `android/`: Android-focused scanning and deployment-related code
- `dlr/`: additional delivery/downloader component
- `tools/`: helper utilities used by the codebase

## Observed Capabilities

Based on the current source layout and code organization, the repository includes logic associated with:

- centralized command dispatch
- bot check-in and session handling
- network attack module selection
- propagation or loading workflows
- Android-targeted scanning/support scripts
- process hiding, persistence, or anti-analysis patterns in bot code

These observations are included to support analysis and triage. They are not an endorsement of use.

## Analysis Notes

Reviewers may want to focus on these areas first:

- `bot/main.c`: main bot runtime, process behavior, connection flow, and anti-analysis logic
- `cnc/listen.go`: command parsing, method definitions, and control-plane behavior
- `api/main.go`: API surface, authentication flow, and exposed control endpoints
- `loader/src/`: loader-side networking, propagation, and binary handling
- `android/`: Android scanning and upload scripts that may indicate propagation workflow

## Safe Handling Guidance

- Do not run this code on an internet-connected host.
- Do not compile or execute samples outside an isolated lab.
- Do not reuse any embedded infrastructure values, credentials, or scripts.
- Remove or redact any live domains, IPs, tokens, or personal identifiers before publishing.
- Prefer sharing derived indicators, behavior notes, and detections instead of runnable artifacts.

## Recommended Publication Positioning

If this repository is being uploaded for archival or research purposes, keep the project description explicit. A suitable summary would be:

`Archived malware research sample for reverse engineering, detection development, and incident response study. Not for deployment or operational use.`

## Disclaimer

This repository may contain malicious or dual-use code. Anyone handling it is responsible for complying with applicable law, platform policy, and internal security controls.

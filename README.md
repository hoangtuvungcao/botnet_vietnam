# 🇻🇳 Vietnam Botnet Deployment Stack (Katana Edition)

> **Archived malware research sample** for reverse engineering, detection development, and incident response study. Not for deployment or operational use.

---

## ⚡ Overview
This repository contains a sophisticated botnet control stack, including command-and-control components, bot code, loaders, and Android scanning utilities. It is structured for high-performance deployment and management of a distributed botnet infrastructure.

## 🏗️ Architecture

| Component | Description |
| :--- | :--- |
| `📁 api/` | Go-based HTTP API layer for remote control endpoints. |
| `📁 cnc/` | Command-and-Control server core with session handling. |
| `📁 bot/` | Multi-threaded binary payload with network attack modules. |
| `📁 loader/` | Mass-exploitation propagation and delivery workflows. |
| `📁 android/` | Specialized mobile scanning and infector scripts. |
| `📁 dlr/` | Lightweight downloader/delivery mechanism. |
| `📁 tools/` | Cryptographic utilities, HMAC generators, and XOR tools. |

## 🚀 Key Features
- **Centralized Command Dispatch**: Advanced session management via CNC.
- **Selective Attack Modules**: Dynamic method selection for network stress testing.
- **Multi-Vector Propagation**: Integrated loaders for heterogeneous environments.
- **Android Integration**: Dedicated scripts for mobile-based recruitment.
- **Anti-Analysis**: Built-in persistence and process hiding logic.

---

## 🔬 Research & Analysis
This codebase is a valuable reference for:
- Reverse engineering complex C/Go malware.
- Analyzing C2 communication protocols.
- Identifying exploitation patterns for IoT and mobile devices.
- Developing robust detection signatures (YARA/Suricata).

## ⚠️ Safety Disclaimer
**This repository contains malicious code.** 
- Do **NOT** run on internet-connected hosts.
- Use only in **isolated Lab environments**.
- For researchers and security professionals **ONLY**.

---
*Vietnam Botnet Deploy - Research Archive*


# Revs Vault Studio

![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6?style=flat-square)
![Languages](https://img.shields.io/badge/Languages-TR%20%7C%20EN-10B981?style=flat-square)
![Built with AI](https://img.shields.io/badge/Development-AI--Assisted-8B5CF6?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-F59E0B?style=flat-square)

Local, offline-first encrypted password & identity vault for Windows — built with **Argon2id (64 MiB)**, **AES-256-GCM**, RFC 6238 TOTP 2FA, Win32 secure clipboard protection, and the Revs Studio ecosystem design language.

> **Transparency Note / Şeffaflık Notu:**
> Designed, directed, and tested by **Rev**, and **developed with AI assistance**.
> *Bu uygulama **Rev** tarafından tasarlanıp test edilmiş ve **yapay zeka desteğiyle geliştirilmiştir**.*

## Highlights / Özellikler

- **Strong Local Cryptography:** Argon2id (`time_cost=3`, `memory_cost=65536` [64 MiB], `parallelism=2`, `hash_len=32`, 16-byte random salt) + AES-256-GCM with fresh 12-byte nonces and AAD-bound `RVLT1` header integrity.
- **Atomic Storage & Encrypted Backups:** Crash-safe `temp -> flush + fsync -> os.replace()` writes with rotating encrypted backups (latest 5 versions) and custom vault location / verified move support.
- **Zero HTTP Leakage:** Local HTTP server serves only static UI assets; all vault operations run exclusively across the PyWebView JS-Python bridge.
- **Win32 Secure Clipboard & Auto-Lock:** Excludes copied secrets from Windows `Win+V` clipboard history and cloud sync, auto-clears copied secrets, zeroes in-memory keys (`bytearray`), and enforces escalating brute-force backoff.
- **Identity-First Workflow:** Automatic sidebar grouping by registered email address, `Ctrl+K` instant search, live 6-digit RFC 6238 TOTP codes, CSPRNG password/passphrase generator, and Security Audit.

## Pre-built Installers / Hazır Kurulumlar

Ready-to-use Windows installers are distributed via **[Revelliuss/revs-releases](https://github.com/Revelliuss/revs-releases)**.

# KavachDPI

**Verifiable WebCrypto Trust Layer & AI-Resilient Anomaly Firewall for Digital Public Infrastructure (DPI)** — built for **Hack2skill Build 2036** (*Track: Digital Infrastructure*).

## Links
- **Live Web App:** https://nitnx.github.io/kavach-dpi/
- **Demo Video (1080p Narrated MP4):** [Release v1.0.0](https://github.com/nitnx/kavach-dpi/releases/tag/v1.0.0)

## Problem
India's DPI rails (UPI, ONDC, DigiLocker, ABDM) process billions of intents across heterogeneous client apps and autonomous AI agents. Traditional perimeter WAFs fail when malicious MitM mutations, duplicate nonce replays, homoglyph lookalike domains, or prompt-injected agent metadata look syntactically valid.

## Solution Architecture
KavachDPI pairs **hardware-backed WebCrypto cryptography (`SHA-256` + `HMAC-SHA256`)** with a **7-signal real-time behavioral & AI-safety firewall** running in sub-millisecond latency:
1. **Canonical Cryptographic Envelopes (`signDpiIntent`)**: Binds protocol, sender VPA/DID, recipient domain, amount, nonce, and metadata. Any 1-bit payload mutation breaks HMAC verification immediately (`CRYPTO_SIG_TAMPER`).
2. **Stateful Replay Nonce Guard (`NONCE_REPLAY_COLLISION`)**: Rejects duplicate/replayed envelopes across sessions.
3. **AI-Agent & DPI Threat Rules**: Flags `AI_AGENT_PROMPT_INJECTION`, `PHISHING_OR_HOMOGLYPH_DOMAIN`, `VELOCITY_OR_IMPOSSIBLE_TRAVEL`, `LOW_DEVICE_ATTESTATION`, and `STALE_INTENT_TTL` into `ALLOW`, `STEP_UP_MFA`, or `QUARANTINE`.
4. **Adversarial Stress Benchmark Lab**: Runs live WebCrypto attack suites measuring detection recall (`100%`), false positives (`0%`), latency (`µs`), and throughput (`ops/sec`).

## Quick Start
```bash
npm install
npm test
npm run build
npm run dev -- --port 5178
```

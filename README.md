# 🦀 BahaTech x402 & Apify Standby Compliance MCP Server (`100% Rust`)

Unified Streamable-HTTP Model Context Protocol (`/mcp`) server monetized simultaneously via:

1. **x402 v2 Protocol (`HTTP 402 Payment Required` + Base USDC `eip155:8453`):** Autonomous AI agents receive `N` free evaluation calls per IP (`X402_FREE_DAILY_CALLS=3`) and automatically settle `$0.025 USDC` micropayments (`X402_PRICE_ATOMIC_USDC=25000`) via `PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` headers.
2. **Apify Store Standby Pay-Per-Event (`POST /v2/actor-runs/:runId/charge`):** Responds to Apify Standby readiness probes (`GET /`) and bills `cyber_compliance_audit` events automatically (`80%` net developer payout, `$0` out-of-pocket infra).

## Exported MCP Tools (`POST /mcp`)
- `mcp_inspect_payload` — Sub-millisecond AI Agent DLP & indirect prompt-injection RCE firewall.
- `ce_generate_firmware_sbom` — EU Machinery Regulation `(EU) 2023/1230` & Cyber Resilience Act `(CRA)` CycloneDX `1.5` PLC/HMI SBOM generator.
- `domain_spf_dmarc_audit` — Live SPF/DMARC email-spoofing & GDPR/KVKK posture auditor.

## Deploy
- **Apify Store:** Import this repository in Apify Console (`Actors -> Create new -> Link Git repository`), enable **Standby Mode**, and add Pay-Per-Event `cyber_compliance_audit` (`$0.05/event`).
- **x402 Standalone / Cloudflare / Fly.io:** Set `X402_PAY_TO_WALLET=0xYourBaseWalletAddress` and `X402_ENABLED=1`.

# 🦀 BahaTech x402 & Apify Standby Compliance MCP Server (`100% Rust`)

Unified Streamable-HTTP Model Context Protocol (`/mcp`) server monetized simultaneously via:

1. **x402 v2 Protocol (`HTTP 402 Payment Required` + Base USDC `eip155:8453`):** Allows `1` single evaluation call per IP (`X402_FREE_DAILY_CALLS=1` for directory health checks), then enforces **enterprise B2B per-audit pricing** (`$2.50 USDC` for `ce_generate_firmware_sbom`, `$0.75 USDC` for `domain_spf_dmarc_audit`, `$0.50 USDC` for `mcp_inspect_payload`).
2. **Apify Store Standby Pay-Per-Event (`POST /v2/actor-runs/:runId/charge`):** Responds to Apify Standby readiness probes (`GET /`) and bills tiered units (`1x` to `5x` `$0.50` base unit = `$0.50 – $2.50` per audit, `80%` net developer payout, `$0` out-of-pocket infra).

## Exported MCP Tools (`POST /mcp`)
- `mcp_inspect_payload` — Sub-millisecond AI Agent DLP & indirect prompt-injection RCE firewall.
- `ce_generate_firmware_sbom` — EU Machinery Regulation `(EU) 2023/1230` & Cyber Resilience Act `(CRA)` CycloneDX `1.5` PLC/HMI SBOM generator.
- `domain_spf_dmarc_audit` — Live SPF/DMARC email-spoofing & GDPR/KVKK posture auditor.

## Deploy
- **Apify Store:** Import this repository in Apify Console (`Actors -> Create new -> Link Git repository`), enable **Standby Mode**, and set Pay-Per-Event `cyber_compliance_audit` base unit to **`$0.50/unit`** (automatically bills `$2.50` per EU CRA SBOM, `$1.00` per Domain Audit, `$0.50` per DLP Security Check).
- **x402 Standalone / Cloudflare / Fly.io:** Set `X402_PAY_TO_WALLET=0xYourBaseWalletAddress` and `X402_ENABLED=1`.

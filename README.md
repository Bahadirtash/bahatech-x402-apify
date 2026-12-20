# 🦀 BahaTech x402 & Apify Standby Compliance MCP Server (`100% Rust`)

<!-- BAHATECH-MULTI-CHANNEL-START -->
## Enterprise Offline License, Cloud API & AI Agent Endpoint

- **Full Offline Lifetime License (`$0/mo`, zero cloud upload):** [CE-CyberOS (MakineShield) — EU 2023/1230 CRA PLC/HMI SBOM Studio — $249](https://omni.bahatechsoftware.com/ce-cyberos-machinery-cra-sbom.html)  
  *Need all 14 compliance & cybersecurity suites + Chrome MV3 Extensions?* [Omni All-14 Master Pass — $499](https://omni.bahatechsoftware.com/#bundle)
- **Hosted Cloud API (Pay-Per-Event, zero setup):** [Apify Store — `bahatech/bahatech-cyber-compliance-mcp`](https://apify.com/bahatech/bahatech-cyber-compliance-mcp)
- **AI Agent Pay-Per-Call (`x402` v2 Base Mainnet USDC, PayAI Bazaar indexed):** [`https://bahatech-revenue-engine-5imrbgsjoq-ew.a.run.app`](https://bahatech-revenue-engine-5imrbgsjoq-ew.a.run.app)

### Run as a CI/CD GitHub Action (`$0`)
```yaml
name: Compliance Check
on: [push, pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Bahadirtash/bahatech-x402-apify@v1
        with:
          target_domain: "example.com"
          plc_hmi_stack: "Siemens S7-1500 PLC / CODESYS 3.5 / OpenSSL 3.0.13"
```

<!-- BAHATECH-MULTI-CHANNEL-END -->

[![bahatech-x402-apify MCP server](https://glama.ai/mcp/servers/Bahadirtash/bahatech-x402-apify/badges/score.svg)](https://glama.ai/mcp/servers/Bahadirtash/bahatech-x402-apify)

Unified 100% Pure Rust Streamable-HTTP Model Context Protocol (`POST /mcp`) server monetized simultaneously via **x402 v2 (`HTTP 402 Payment Required` on Base Mainnet USDC `eip155:8453`)** and **Apify Store Standby Pay-Per-Event (`80%` developer revenue share)**.

## 🌐 Live 24/7 Production Endpoint (Zero Setup)

Connect any MCP client (Claude Code, Cursor, Windsurf, x402-fetch, Coinbase AgentKit) directly to our 24/7 Cloud Run Rust endpoint:

- **Streamable-HTTP MCP URL:** `https://bahatech-revenue-engine-5imrbgsjoq-ew.a.run.app/mcp`
- **Discovery Manifests:**
  - `https://omni.bahatechsoftware.com/.well-known/mcp.json`
  - `https://omni.bahatechsoftware.com/.well-known/x402.json`
- **Glama MCP Inspector:** https://glama.ai/mcp/servers/Bahadirtash/bahatech-x402-apify
- **Enterprise Web Studios & Lifetime Licenses:** https://omni.bahatechsoftware.com/

```json
{
  "mcpServers": {
    "bahatech-compliance-x402": {
      "url": "https://bahatech-revenue-engine-5imrbgsjoq-ew.a.run.app/mcp"
    }
  }
}
```

## 💰 Dual Machine-to-Machine Billing Rails

1. **x402 v2 Protocol (`HTTP 402 Payment Required` + Base USDC `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`):**
   - Allows `1` free evaluation call per IP (`X402_FREE_DAILY_CALLS=1`), then returns standard `x402Version: 2` `PAYMENT-REQUIRED` headers settling directly on Base Mainnet (`eip155:8453`).
2. **Apify Store Standby Pay-Per-Event (`POST /v2/actor-runs/:runId/charge`):**
   - Pre-configured `.actor/actor.json` (`usesStandbyMode: true`, `webServerMcpPath: "/mcp"`) billing `1x`–`5x` event units per compliance audit.

## 🛠️ Exported Enterprise MCP Tools (`POST /mcp`)

| Tool | x402 Tier | Description |
|---|---|---|
| `ce_generate_firmware_sbom` | `$2.50 USDC` | Generates EU Machinery Regulation `(EU) 2023/1230` (effective Jan 20, 2027) & EU Cyber Resilience Act `(CRA)` CycloneDX `1.5` firmware SBOM. |
| `kasakalkan_pdf_iban_forensics` | `$1.00 USDC` | Validates ISO-13616 Mod-97 international IBANs and detects Business Email Compromise (BEC) lookalike sender domains. |
| `domain_spf_dmarc_audit` | `$0.75 USDC` | Audits corporate domain SPF & DMARC DNS posture for GDPR/KVKK email-spoofing risk. |
| `mcp_inspect_payload` | `$0.50 USDC` | Sub-millisecond AI Agent DLP secret redaction & indirect prompt-injection RCE firewall. |

## 🚀 Self-Host or Deploy to Apify Store

- **Apify Store:** Import `https://github.com/Bahadirtash/bahatech-x402-apify` in Apify Console (`Actors -> Create new -> Link Git repository`), enable **Standby Mode**, and set Pay-Per-Event `cyber_compliance_audit` base unit to `$0.50`.
- **Standalone Rust Binary:**
  ```bash
  cargo build --release
  X402_PAY_TO_WALLET=0xYourBaseWallet X402_ENABLED=1 ./target/release/bahatech-x402-apify
  ```

## License
MIT — Built by [BahaTech Software LLC](https://omni.bahatechsoftware.com/).

<!-- BAHATECH-ECOSYSTEM-START -->

## Official Packages, Extensions & Pro License

- **crates.io (100% Pure Rust CLI):** `cargo install bahatech-x402-apify` — [https://crates.io/crates/bahatech-x402-apify](https://crates.io/crates/bahatech-x402-apify)
- **Glama.ai MCP Directory:** [https://glama.ai/mcp/servers/@Bahadirtash/bahatech-x402-apify](https://glama.ai/mcp/servers/@Bahadirtash/bahatech-x402-apify)
- **Mozilla Firefox Add-on:** [https://addons.mozilla.org/en-US/firefox/addon/shieldmsp-live-spfdmarc-radar/](https://addons.mozilla.org/en-US/firefox/addon/shieldmsp-live-spfdmarc-radar/)
- **Open VSX (Cursor / Windsurf / VSCodium, Verified):** [https://open-vsx.org/namespace/bahatech](https://open-vsx.org/namespace/bahatech)
- **24/7 x402 v2 / MonetizedMCP Endpoint (Base USDC):** `https://bahatech-revenue-engine-5imrbgsjoq-ew.a.run.app/mcp`
- **Interactive Compliance Guide:** [https://omni.bahatechsoftware.com/guides/x402-rust-mcp-pay-per-call-usdc-guide.html](https://omni.bahatechsoftware.com/guides/x402-rust-mcp-pay-per-call-usdc-guide.html)
- **Instant Pro / Master Pass License (Polar.sh — Card / Apple Pay / Google Pay):** [Buy via Polar.sh](https://buy.polar.sh/polar_cl_5yxTbK6aQ8tbawReNw0H5ugFxXFUJW78Yc8uG114aSU) • [All 15 Suites Storefront](https://omni.bahatechsoftware.com)

<!-- BAHATECH-ECOSYSTEM-END -->

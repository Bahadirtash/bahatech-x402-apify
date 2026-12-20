# Installing BahaTech EU CRA CycloneDX SBOM & MCP DLP Firewall in Cline

This server is written in **100% memory-safe Rust** (`std` + `serde_json`, zero Node/Python runtime dependencies) and supports **Streamable-HTTP MCP** with SSRF IP-pinning.

## Option 1 — Zero-Install Remote Endpoint (Fastest)

Add this remote MCP server URL to your Cline `cline_mcp_settings.json`:

```json
{
  "mcpServers": {
    "bahatech-x402-apify": {
      "url": "https://bahatech-revenue-engine-5imrbgsjoq-ew.a.run.app",
      "transportType": "streamableHttp"
    }
  }
}
```

- **Apify Store Managed Hosting:** https://apify.com/bahatech/bahatech-cyber-compliance-mcp
- **Full Offline Lifetime License ($249):** https://omni.bahatechsoftware.com/ce-cyberos-machinery-cra-sbom.html

## Option 2 — Build & Run Locally (100% Rust)

```bash
git clone https://github.com/Bahadirtash/bahatech-x402-apify.git
cd bahatech-x402-apify
cargo build --release
PORT=8080 ./target/release/bahatech-x402-apify
```

Then point Cline at `http://127.0.0.1:8080/mcp` using `streamableHttp` transport.
Verify health with `curl -s http://127.0.0.1:8080/health`.

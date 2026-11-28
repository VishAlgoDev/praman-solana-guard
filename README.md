# Praman Solana Spend Guard

Standalone Pre-Signature Firewall for Autonomous Solana Wallets (`Legacy`, `VersionedTransaction v0`, and `SPL Token-2022`).

## What It Stops Before Bytes Are Signed
1. Compromised `@solana/web3.js` supply-chain hooks (`addToQueue` / hijacked 1.95.6–1.95.7 exfiltration).
2. Unresolved Address Lookup Tables (ALTs) on v0 VersionedTransactions (fail-closed circuit breaker).
3. Known malicious drainer wallets (`FnvLGtucz4...`).
4. SPL Token-2022 `PermanentDelegate` (TLV 12), `TransferHook` (TLV 14), and `FreezeAuthority` traps.
5. `20,022` US Treasury OFAC SDN & Consolidated Non-SDN/CMIC screening + per-tx & cumulative session spend caps.

## Zero-Key Quickstart
```bash
npm install
npm test
npm run devnet
```

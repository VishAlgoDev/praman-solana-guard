# JUDGE Verification Guide — Praman Solana Spend Guard

1. Run unit tests: `npm test` (validates supply chain `@solana/web3.js` backdoor protection, OFAC SDN screening, Token-2022 TLV PermanentDelegate/TransferHook checks, cumulative cap enforcement).
2. Health Check: `GET /api/health`.
3. Interactive Firewall Test: `POST /api/evaluate` with `{"scenario":"drainer"}` -> returns `HALTED`.
4. Live Telegraph Escrow Receipts: `GET /api/telegraph-receipts` -> inspects real `SANCTIONS_SCREENING_MATCH_GENERAL` paid Escrow receipts.

Dilithium block limits (consensus)
----------------------------------

A new buried deployment, `dilithium_limits`, changes four consensus rules:

- The block sigop cost limit goes from 80000 to 160000.
  `getblocktemplate` reports the limit for the block being templated.
- P2MR leaves contribute 0 to the block sigop total (matching BIP342 v1
  tapscript) once `dilithium_limits` is active; their signature checks are
  bounded by `m_validation_weight_left` instead.
- Each P2MR Dilithium5 (ML-DSA-87) signature check is charged 2829
  validation weight instead of 500, so each extra check of one signature
  needs about 2829 more witness bytes. A minimal single-key Dilithium5 leaf
  can check its signature twice, down from fourteen. `OP_CHECKMULTISIGDILITHIUM`
  charges once per key tried, and a depth-0 1-of-20 signed by the first key
  tries all 20. That spend's witness budget is 56592, so 2829 is the highest
  charge that still fits (20 * 2829 = 56580 <= 56592; 20 * 2830 = 56600
  exceeds it). Mempool policy applies 2829 on every network.
- Legacy and P2SH sigop counts no longer wrap at 2^32. ~268 KB of
  `OP_CHECKMULTISIGDILITHIUM` in an output script used to wrap the legacy
  cost, cancelling sigops elsewhere in the transaction.

Mainnet, signet, and regtest enforce `dilithium_limits` from height 1.
Testnet keeps `nDilithiumLimitsHeight` unscheduled by default so nodes remain
consensus-compatible with the running Dilithium5 testnet (`v0.6.0-testnet`).
Regtest can move the height with `-testactivationheight=dilithium_limits@<n>`.
Blocks below the height keep the pre-activation rules.

Additionally, reserved opcode `0xbf` (`OP_DILITHIUM_PUBKEY`) is removed from
script execution (failing with `SCRIPT_ERR_BAD_OPCODE` while staying outside
`IsOpSuccess`), and pre-Taproot `MAX_OPCODE` is capped at `OP_NOP10`.

`getdeploymentinfo` lists `dilithium_limits`, and `libbtqconsensus` gains
`btqconsensus_SCRIPT_FLAGS_VERIFY_DILITHIUM_LIMITS`.

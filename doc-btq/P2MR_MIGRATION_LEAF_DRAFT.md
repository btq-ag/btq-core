# Draft P2MR migration leaf derivation and encoding

This draft gives reviewers of [#353](https://github.com/btq-ag/btq-core/issues/353) a concrete single-signer recovery format and a reproducible vector. The example leaf version is provisional. Wallets must wait for consensus enforcement before issuing addresses that use it.

## Wallet derivation

Generate an independent 32-byte wallet root secret with a cryptographically secure random number generator. [#354](https://github.com/btq-ag/btq-core/issues/354) tracks the wallet root and migration from the existing descriptor key derivation. An independent root can feed both signing and recovery derivations with distinct purpose labels. The wallet keeps the root and the derived recovery secrets out of public descriptors, watch-only exports, and PSBTs.

Derive the 32-byte recovery secret `r` with [RFC 5869 HKDF](https://www.rfc-editor.org/rfc/rfc5869) using HMAC-SHA-512. The wallet root supplies the entropy for the derived secrets. The public, versioned salt is the ASCII string `BTQ/migration-recovery/v1`, without a terminator. Concatenate the following fields in order for the HKDF info.

| Field | Encoding |
| --- | --- |
| Network ID | 32 bytes. For BTQ mainnet, public testnet, and regtest, use the genesis block hash in wire byte order, the reverse of the displayed hex. |
| Policy ID | 32 bytes sampled from a cryptographically secure random number generator once per account and address policy under this root. |
| Branch | One byte. `00` for receive and `01` for change. Other values are reserved. |
| Address index | Four bytes, unsigned and big endian, in the range 0 through 2³¹ − 1. |

HKDF works in two steps. **Extract** uses the salt as the HMAC key and the wallet root as the message, producing a 64-byte intermediate key. **Expand** uses that intermediate key as the HMAC key and `info || 0x01` as the message, where `0x01` is a single byte. The first 32 bytes of that output are `r`.

The same root and address context reproduce the same `r` after restore. Changing the network or derivation path gives a separately derived secret. This derivation runs in the wallet. Nodes check the revealed `r` against the leaf commitment.

Networks that share a genesis block with another network, including custom signets, need distinct network IDs defined before wallets can issue v1 addresses on them.

Persist the policy ID and spending-tree template together before issuing the first address. Assign a new policy ID if the template changes. Within a policy and branch, allocate each index once. Place the migration leaf at depth one alongside the ordinary spending subtree. This keeps the placement reproducible even when the ordinary subtree has several leaves.

Backup and restore must preserve the root, derivation version, network and policy IDs, and the template and derivation information needed to recreate historical addresses. The original policy ID is required to restore an address. If a restore cannot establish which indices were already issued, keep the original policy for recovery and use a fresh policy ID for newly issued addresses. Multisig needs a separate threshold recovery design, as described in #353.

All UTXOs at a reused address share its `r`. The single bound reveal must sweep every UTXO there that needs recovery. A later payment to that address has no recovery through this leaf once a commitment has won. See the one-shot and address-reuse rules in #353.

## Consensus byte encoding

The following tags are literal ASCII bytes without terminators. Concatenation is denoted by `||`.

| Value | Encoding |
| --- | --- |
| Leaf payload `C` | `SHA256("BTQ/migration-leaf/v1" || r)` |
| Record identifier `id` | `SHA256("BTQ/migration-id/v1" || r)` |
| Transaction ID `txid` | The 32 raw bytes of the double SHA-256 of the reveal transaction serialized without witness. Reverse the bytes for display. |
| Binding `bind` | `SHA256("BTQ/migration-bind/v1" || r || txid)` |
| Record payload | Exactly 96 bytes, `id || txid || bind`. |

The provisional migration leaf version is `0xc2`. Its script field is the raw 32 bytes of `C`, without a push opcode. Use the [P2MR tree rules](https://bips.dev/360/) to construct the output. For these rules, `TaggedHash(tag, m) = SHA256(SHA256(tag) || SHA256(tag) || m)`. The migration leaf hash is `TaggedHash("TapLeaf", 0xc2 || CompactSize(32) || C)`. Each branch hashes its two child hashes with `TaggedHash("TapBranch", left || right)`, with the lexicographically smaller byte string first. The output script is `0x52 || 0x20 || root`. Its address is Bech32m with witness version 2 and the network HRP, `tbtq` for the example below.

For an enforced migration leaf, require the original witness to consist of exactly three elements, `[r, C, control_block]`. Reject an annex even if the general P2MR parser has already pulled it out of the stack. Require both `r` and `C` to be exactly 32 bytes and the control byte to be `0xc3`. Verify the P2MR inclusion proof and require `SHA256("BTQ/migration-leaf/v1" || r) == C` before evaluating the record. The record carrier, batch envelope, activation, and commitment ordering and maturity rules remain design work in #353.

## Test vector

The vector uses a public dummy root, public testnet's genesis hash, and a change address. The ordinary leaf is `OP_0` at version `0xc0`. The synthetic funding transaction pays 130,000 satoshis to the fixture address in output zero. The reveal spends that output using the migration witness and pays 123,456 satoshis to a fixed dummy destination. Use these values only as a fixture.

| Field | Expected value |
| --- | --- |
| Wallet root | `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` |
| Network ID, wire order | `e28ed4b082fec6a281704c71692a47221e9390f2f2b7feb5b74aa19be9000000` |
| Policy ID | `202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f` |
| Branch and index | `01`, `01020304` |
| Recovery secret `r` | `f3d9eb83d5ddc2b26d22e10136db886ab31e2f64304d8e968bf3663390953c43` |
| Leaf payload `C` | `b48fc2efac9cc85d262d563f1e21cf75df12e46cc3cfccbca97483064e2f746c` |
| Ordinary leaf hash | `e7e4d593fcb72926eedbe0d1e311f41acd6f6ef161dcba081a75168ec4dcd379` |
| Migration leaf hash | `b53681da00063462e029bd0b0030fa24038e5e132da9df941bf389451f059f58` |
| Control block | `c3e7e4d593fcb72926eedbe0d1e311f41acd6f6ef161dcba081a75168ec4dcd379` |
| Merkle root | `0d3e4b5289f27461ebebcd0edeca5de5cb0b1b2dcb6aa8c7942609f5bc5f8279` |
| Output script | `52200d3e4b5289f27461ebebcd0edeca5de5cb0b1b2dcb6aa8c7942609f5bc5f8279` |
| P2MR address | `tbtq1zp5lyk55f7f6xr6lte58dajjauh9skxeded4233u5ycylt0zlsfusqdvj8u` |
| Funding txid, wire order | `5dc9414018bd98a3bb60bf3a1d6b9be8849399f73fbe4eff5681bb3d1e2b35d5` |
| Reveal txid, wire order | `eea4d2fe1f11f02a76aec8e95fe388239ee0b06c96e0c84cb75a7b430038f214` |
| Reveal wtxid, wire order | `09b14e40fb10fa77a5b1ef103c3acea194750ee4ec68d821426f309bbb13322b` |
| Record ID | `2ee6154e46077689799455cfa34c40317b4d16401af08244c150a3ed0c51b341` |
| Binding | `45e6f5410ff20ce26ec3cdf6c76a3b9dc14e2a7e2b2e108447fb7fe37d40d81a` |

```text
funding_tx=0200000001404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f0300000000feffffff01d0fb0100000000002252200d3e4b5289f27461ebebcd0edeca5de5cb0b1b2dcb6aa8c7942609f5bc5f827900000000
reveal_without_witness=02000000015dc9414018bd98a3bb60bf3a1d6b9be8849399f73fbe4eff5681bb3d1e2b35d50000000000feffffff0140e2010000000000225220606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f00000000
reveal_witness=0320f3d9eb83d5ddc2b26d22e10136db886ab31e2f64304d8e968bf3663390953c4320b48fc2efac9cc85d262d563f1e21cf75df12e46cc3cfccbca97483064e2f746c21c3e7e4d593fcb72926eedbe0d1e311f41acd6f6ef161dcba081a75168ec4dcd379
reveal_with_witness=020000000001015dc9414018bd98a3bb60bf3a1d6b9be8849399f73fbe4eff5681bb3d1e2b35d50000000000feffffff0140e2010000000000225220606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f0320f3d9eb83d5ddc2b26d22e10136db886ab31e2f64304d8e968bf3663390953c4320b48fc2efac9cc85d262d563f1e21cf75df12e46cc3cfccbca97483064e2f746c21c3e7e4d593fcb72926eedbe0d1e311f41acd6f6ef161dcba081a75168ec4dcd37900000000
record=2ee6154e46077689799455cfa34c40317b4d16401af08244c150a3ed0c51b341eea4d2fe1f11f02a76aec8e95fe388239ee0b06c96e0c84cb75a7b430038f21445e6f5410ff20ce26ec3cdf6c76a3b9dc14e2a7e2b2e108447fb7fe37d40d81a
```

Run the [reference checks](testing/verify_migration_leaf_vector.py) from the repository root.

```sh
PYTHONPATH=test/functional python3 doc-btq/testing/verify_migration_leaf_vector.py
```

These checks exercise the derivation and wire encodings using BTQ's transaction and P2MR test helpers. The live wallet test belongs with implementation. It should back up and restore a wallet, recover the funded address, publish a commitment, and mine the reveal after the commitment matures. Node tests should also reject malformed witnesses, records on the wrong branch, and spends that violate the earliest-record or maturity rules.

## Related descriptor-wallet reproduction

[Issue #354](https://github.com/btq-ag/btq-core/issues/354) describes BTQ Core's existing descriptor-wallet ML-DSA derivation. The [standalone reproduction](testing/verify_descriptor_mldsa_derivation.py) uses a disposable descriptor in a temporary regtest wallet. It calls `getnewdilithiumaddress` and `getdilithiumpubkey` and verifies the SHA-256 fingerprints of the two 2,592-byte public keys at indices 0 and 1. The expected fingerprints were computed with Python's HMAC independently of the wallet, then with the release's low-level seeded ML-DSA-87 key generation.

Run from the repository root with the directory containing `btqd` and `btq-cli`. The reference run used the [v0.6.0 testnet Linux release](https://github.com/btq-ag/btq-core/releases/tag/v0.6.0-testnet). The `linux-x86_64.zip` SHA-256 digest was `8074c27e9004525f424225cb4f2cc2263c5c253479a8aba5dab909296fa2aab8`.

```sh
python3 doc-btq/testing/verify_descriptor_mldsa_derivation.py /path/to/binaries
```

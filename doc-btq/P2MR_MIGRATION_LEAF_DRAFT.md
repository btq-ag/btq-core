# Draft P2MR migration leaf derivation and encoding

This draft gives reviewers of [#353](https://github.com/btq-ag/btq-core/issues/353) a concrete single-signer recovery format and a reproducible vector. It is a proposal for review. The example leaf version is provisional and wallets must wait for consensus enforcement before issuing addresses that use it.

## Wallet derivation

Use a 32-byte wallet root secret generated with full entropy, independent of elliptic-curve private keys. [#354](https://github.com/btq-ag/btq-core/issues/354) tracks the wallet root and migration from the existing descriptor key derivation. An independent root can feed both signing and recovery derivations with distinct purpose labels. The wallet keeps the root secret and the derived recovery secret out of public descriptors, watch-only exports, and PSBTs.

Derive the 32-byte recovery secret `r` with [RFC 5869 HKDF](https://www.rfc-editor.org/rfc/rfc5869) using HMAC-SHA-512. The input keying material is the wallet root. The salt is the ASCII string `BTQ/migration-recovery/v1`, without a terminator. The HKDF info is the concatenation below, in order.

| Field | Encoding |
| --- | --- |
| Network ID | 32 bytes. For BTQ mainnet and public testnet, use the genesis block hash in wire byte order, the reverse of the displayed hex. |
| Policy ID | 32 bytes. A stable wallet-assigned identifier for this account and address policy. |
| Branch | One byte. `00` for receive and `01` for change. |
| Address index | Four bytes, unsigned and big endian. |

The wallet must assign a different policy ID to each policy that can produce a distinct funded address for the same branch and index under one root, including when the spending tree changes. Use a new index for each new address within that policy. Reusing the tuple for different addresses reuses `r` and therefore shares the one-shot commitment across them. Wallet and restore implementations must agree on the network ID before issuing addresses. A network that shares a genesis block with another network, such as a custom signet, needs an explicitly distinct network ID before it can use this derivation.

Backups must preserve the root, the derivation version, the network and policy IDs, and the address policy and derivation information needed to reconstruct the original spending tree. Restore must regenerate the same `r`, commitment, and P2MR address for a historical branch and index. Multisig needs a separate threshold recovery design, as described in #353.

## Consensus byte encoding

The wallet derives `r`. A validator verifies the revealed bytes and the matching record. The following tags are literal ASCII bytes without terminators. Concatenation is denoted by `||`.

| Value | Encoding |
| --- | --- |
| Leaf payload `C` | `SHA256("BTQ/migration-leaf/v1" || r)` |
| Record identifier `id` | `SHA256("BTQ/migration-id/v1" || r)` |
| Transaction ID `txid` | The 32 raw bytes of the double SHA-256 of the reveal transaction serialized without witness. |
| Binding `bind` | `SHA256("BTQ/migration-bind/v1" || r || txid)` |
| Record payload | Exactly 96 bytes, `id || txid || bind`. |

The proposed P2MR migration leaf uses version `0xc2` for this draft vector. Its script field contains the exact 32 bytes of `C` as data. The existing P2MR leaf hash covers `0xc2 || CompactSize(32) || C`. The proposed reveal witness has exactly three elements, `[r, C, control_block]`, with a 32-byte `r`, a 32-byte `C`, and the standard P2MR control block for this leaf. The control byte is `0xc3`. The reveal format excludes annexes and extra stack elements.

The record carrier, batching envelope, activation, and validation of commitment ordering and maturity remain design work in #353.

## Test vector

The vector uses a public dummy root, a public testnet network ID, a change address, and a dummy transaction. The other P2MR leaf is `OP_0` at version `0xc0` so the vector can reproduce the address without a signing implementation. Use these values only as a fixture.

| Field | Expected value |
| --- | --- |
| Wallet root | `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` |
| Network ID, wire order | `e28ed4b082fec6a281704c71692a47221e9390f2f2b7feb5b74aa19be9000000` |
| Policy ID | `202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f` |
| Branch and index | `01`, `01020304` |
| Recovery secret `r` | `f3d9eb83d5ddc2b26d22e10136db886ab31e2f64304d8e968bf3663390953c43` |
| Leaf payload `C` | `b48fc2efac9cc85d262d563f1e21cf75df12e46cc3cfccbca97483064e2f746c` |
| P2MR address | `tbtq1zp5lyk55f7f6xr6lte58dajjauh9skxeded4233u5ycylt0zlsfusqdvj8u` |
| Record ID | `2ee6154e46077689799455cfa34c40317b4d16401af08244c150a3ed0c51b341` |
| Transaction ID, wire order | `98f258a97500e5ee0e9039c9f1aece692f88ab61ddf1a42f5920bf6b670fd60a` |
| Binding | `e352cb182d04f8f5ac32bfb41fbfc59965c517704880bdd136201530ec761989` |

From the repository root, run the reference checks with Python and the existing BTQ transaction and P2MR test helpers.

```sh
PYTHONPATH=test/functional python3 doc-btq/testing/verify_migration_leaf_vector.py
```

The [reference checks](testing/verify_migration_leaf_vector.py) include the full transaction bytes, leaf hash, control block, output script, and record. They also check that changing the network, policy, branch, or index changes `r`, that changing the witness leaves the record intact, and that changing the destination changes the binding. Once wallet code exists, a separate backup and restore test should start with a funded address, restore the wallet from backup, and recreate the address and its recovery witness.

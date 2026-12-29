// Copyright (c) 2026 The BTQ Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <psbt.h>
#include <wallet/p2mr.h>

#include <core_io.h>
#include <crypto/dilithium_key.h>
#include <interfaces/chain.h>
#include <key.h>
#include <key_io.h>
#include <policy/policy.h>
#include <rpc/protocol.h>
#include <rpc/request.h>
#include <rpc/util.h>
#include <script/dilithium_leaf.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/solver.h>
#include <span.h>
#include <univalue.h>
#include <util/strencodings.h>
#include <util/time.h>
#include <util/translation.h>
#include <wallet/coincontrol.h>
#include <wallet/fees.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/spend.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>

#include <algorithm>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <tuple>
#include <utility>

namespace wallet {

bool WalletHaveDilithiumKey(const CWallet& wallet, const CKeyID& keyid)
{
    return wallet.HaveDilithiumKeyAnywhere(keyid);
}

namespace {
constexpr const char* P2MR_STATE_CREATED{"created"};

struct P2MRKeyRequirements {
    std::set<CKeyID> dilithium_key_ids;
    std::set<XOnlyPubKey> xonly_pubkeys;
};

std::string NewP2MRId()
{
    return GetRandHash().GetHex().substr(0, 16);
}

UniValue LeafToUniValue(const P2MRTreeLeaf& leaf)
{
    UniValue out(UniValue::VOBJ);
    out.pushKV("depth", leaf.depth);
    out.pushKV("leaf_version", leaf.leaf_version);
    out.pushKV("script", HexStr(leaf.script));
    return out;
}

UniValue BuildMetadataJSON(const std::string& id,
                           const std::string& address,
                           const CScript& script_pub_key,
                           const uint256& merkle_root,
                           const std::string& label,
                           const std::vector<P2MRTreeLeaf>& leaves,
                           int64_t created_at)
{
    UniValue meta(UniValue::VOBJ);
    meta.pushKV("id", id);
    meta.pushKV("address", address);
    meta.pushKV("scriptPubKey", HexStr(script_pub_key));
    meta.pushKV("merkle_root", HexStr(merkle_root));
    meta.pushKV("created_at", created_at);
    meta.pushKV("label", label);
    meta.pushKV("state", P2MR_STATE_CREATED);
    meta.pushKV("tree", P2MRTreeToUniValue(leaves));
    return meta;
}

bool DecodeMetadata(const std::string& raw, UniValue& out)
{
    return out.read(raw) && out.isObject();
}

// Sibling order does not change the merkle root, so the same tree can be
// listed in more than one depth-first order. This only compares the leaf
// multiset; it does not pin the shape.
bool SameP2MRTree(const std::vector<P2MRTreeLeaf>& a, const std::vector<P2MRTreeLeaf>& b)
{
    if (a.size() != b.size()) return false;
    const auto key = [](const P2MRTreeLeaf& leaf) { return std::tie(leaf.depth, leaf.leaf_version, leaf.script); };
    const auto less = [&](const P2MRTreeLeaf& x, const P2MRTreeLeaf& y) { return key(x) < key(y); };
    auto sa = a;
    auto sb = b;
    std::sort(sa.begin(), sa.end(), less);
    std::sort(sb.begin(), sb.end(), less);
    return std::equal(sa.begin(), sa.end(), sb.begin(), [&](const P2MRTreeLeaf& x, const P2MRTreeLeaf& y) { return key(x) == key(y); });
}

void AddDilithiumKeyIDFromHash(Span<const unsigned char> bytes, std::set<CKeyID>& out)
{
    if (bytes.size() != uint160::size()) return;
    CKeyID keyid;
    std::copy(bytes.begin(), bytes.end(), keyid.begin());
    out.insert(keyid);
}

void AddDilithiumKeyIDFromPubKey(const CDilithiumPubKey& pubkey, std::set<CKeyID>& out)
{
    if (!pubkey.IsValid()) return;
    const uint160 id = pubkey.GetID();
    CKeyID keyid;
    std::copy(id.begin(), id.end(), keyid.begin());
    out.insert(keyid);
}

std::set<CKeyID> GetP2MRDilithiumKeyIDs(const std::vector<P2MRTreeLeaf>& leaves)
{
    std::set<CKeyID> key_ids;
    for (const P2MRTreeLeaf& leaf : leaves) {
        CScript script{leaf.script.begin(), leaf.script.end()};
        std::vector<std::vector<unsigned char>> solutions;
        const TxoutType which_type = Solver(script, solutions);
        switch (which_type) {
        case TxoutType::DILITHIUM_PUBKEY: {
            if (solutions.empty()) break;
            const CDilithiumPubKey pubkey{solutions[0]};
            AddDilithiumKeyIDFromPubKey(pubkey, key_ids);
            break;
        }
        case TxoutType::DILITHIUM_PUBKEYHASH:
        case TxoutType::DILITHIUM_WITNESS_V0_KEYHASH:
            if (!solutions.empty()) AddDilithiumKeyIDFromHash(solutions[0], key_ids);
            break;
        case TxoutType::DILITHIUM_MULTISIG:
            for (size_t i = 1; i + 1 < solutions.size(); ++i) {
                const CDilithiumPubKey pubkey{solutions[i]};
                AddDilithiumKeyIDFromPubKey(pubkey, key_ids);
            }
            break;
        default: {
            // Threshold accumulator and hybrid leaves spell out their key
            // checks opcode by opcode, so Solver does not recognize them.
            const P2MRDilithiumLeafPolicy policy = ParseP2MRDilithiumLeaf(script);
            if (policy.type != P2MRLeafTemplate::THRESHOLD_ACCUMULATOR &&
                policy.type != P2MRLeafTemplate::HYBRID_DILITHIUM_SCHNORR) break;
            for (const CDilithiumPubKey& pubkey : policy.pubkeys) {
                AddDilithiumKeyIDFromPubKey(pubkey, key_ids);
            }
            break;
        }
        }
    }
    return key_ids;
}

void AddXOnlyKeyIfValid(Span<const unsigned char> bytes, std::set<XOnlyPubKey>& out)
{
    if (bytes.size() != XOnlyPubKey::size()) return;
    const XOnlyPubKey pubkey{bytes};
    if (pubkey.IsFullyValid()) out.insert(pubkey);
}

void AddP2MRXOnlyKeys(const CScript& script, std::set<XOnlyPubKey>& out)
{
    if (script.size() == 34 && script[0] == XOnlyPubKey::size() && script[33] == OP_CHECKSIG) {
        AddXOnlyKeyIfValid(Span<const unsigned char>{script.data() + 1, XOnlyPubKey::size()}, out);
    }

    // The hybrid Dilithium+schnorr leaf also commits to a BIP340 key.
    const P2MRDilithiumLeafPolicy policy = ParseP2MRDilithiumLeaf(script);
    for (const XOnlyPubKey& pubkey : policy.schnorr_pubkeys) {
        if (pubkey.IsFullyValid()) out.insert(pubkey);
    }

    const auto multi_a = MatchMultiA(script);
    if (!multi_a) return;
    for (Span<const unsigned char> keyspan : multi_a->second) {
        AddXOnlyKeyIfValid(keyspan, out);
    }
}

P2MRKeyRequirements GetP2MRKeyRequirements(const std::vector<P2MRTreeLeaf>& leaves)
{
    P2MRKeyRequirements out;
    out.dilithium_key_ids = GetP2MRDilithiumKeyIDs(leaves);
    for (const P2MRTreeLeaf& leaf : leaves) {
        if (leaf.leaf_version != TAPROOT_LEAF_TAPSCRIPT) continue;
        AddP2MRXOnlyKeys(CScript{leaf.script.begin(), leaf.script.end()}, out.xonly_pubkeys);
    }
    return out;
}

bool WalletHaveXOnlyKey(const CWallet& wallet, const XOnlyPubKey& pubkey)
{
    for (ScriptPubKeyMan* spk_man : wallet.GetAllScriptPubKeyMans()) {
        if (auto desc_spk_man = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man)) {
            LOCK(desc_spk_man->cs_desc_man);
            if (desc_spk_man->HaveKeyByXOnly(pubkey)) return true;
        } else if (auto legacy_spk_man = dynamic_cast<LegacyScriptPubKeyMan*>(spk_man)) {
            for (const CKeyID& keyid : pubkey.GetKeyIDs()) {
                if (legacy_spk_man->HaveKey(keyid)) return true;
            }
        }
    }
    return false;
}

bool IsOpTrueLeaf(const P2MRTreeLeaf& leaf)
{
    return leaf.leaf_version == TAPROOT_LEAF_TAPSCRIPT &&
           leaf.script.size() == 1 &&
           leaf.script[0] == OP_TRUE;
}

//! Keys this wallet holds vs signatures the leaf requires.
//! nullopt means the script is not a recognised Dilithium spend template.
std::optional<std::pair<int, int>> DilithiumLeafKeyCounts(const CWallet& wallet, const CScript& script)
{
    const P2MRDilithiumLeafPolicy policy = ParseP2MRDilithiumLeaf(script);
    if (policy.IsValid()) {
        int available = 0;
        for (const CDilithiumPubKey& pubkey : policy.pubkeys) {
            CKeyID keyid;
            const uint160 id = pubkey.GetID();
            std::copy(id.begin(), id.end(), keyid.begin());
            if (WalletHaveDilithiumKey(wallet, keyid)) ++available;
        }
        return std::make_pair(available, policy.m);
    }

    // ParseP2MRDilithiumLeaf does not cover pkh / wpkh leaves.
    std::vector<std::vector<unsigned char>> solutions;
    const TxoutType which_type = Solver(script, solutions);
    if (which_type != TxoutType::DILITHIUM_PUBKEYHASH &&
        which_type != TxoutType::DILITHIUM_WITNESS_V0_KEYHASH) {
        return std::nullopt;
    }
    if (solutions.empty() || solutions[0].size() != uint160::size()) return std::nullopt;
    CKeyID keyid;
    std::copy(solutions[0].begin(), solutions[0].end(), keyid.begin());
    return std::make_pair(WalletHaveDilithiumKey(wallet, keyid) ? 1 : 0, 1);
}

bool IsDilithiumLeafSpendable(const CWallet& wallet, const CScript& script)
{
    const auto counts = DilithiumLeafKeyCounts(wallet, script);
    return counts && counts->first >= counts->second;
}

bool IsDilithiumLeafParticipating(const CWallet& wallet, const CScript& script)
{
    const auto counts = DilithiumLeafKeyCounts(wallet, script);
    return counts && counts->first >= 1;
}

bool IsXOnlyLeafSpendable(const CWallet& wallet, const CScript& script)
{
    if (script.size() == 34 && script[0] == XOnlyPubKey::size() && script[33] == OP_CHECKSIG) {
        const XOnlyPubKey pubkey{Span<const unsigned char>{script.data() + 1, XOnlyPubKey::size()}};
        return pubkey.IsFullyValid() && WalletHaveXOnlyKey(wallet, pubkey);
    }

    const auto multi_a = MatchMultiA(script);
    if (!multi_a) return false;
    const int required = multi_a->first;
    int available = 0;
    for (Span<const unsigned char> keyspan : multi_a->second) {
        const XOnlyPubKey pubkey{keyspan};
        if (pubkey.IsFullyValid() && WalletHaveXOnlyKey(wallet, pubkey) && ++available >= required) {
            return true;
        }
    }
    return false;
}

bool IsP2MRLeafSpendable(const CWallet& wallet, const P2MRTreeLeaf& leaf)
{
    if (IsOpTrueLeaf(leaf)) return true;
    if (leaf.leaf_version != TAPROOT_LEAF_TAPSCRIPT) return false;
    const CScript script{leaf.script.begin(), leaf.script.end()};
    const P2MRDilithiumLeafPolicy policy = ParseP2MRDilithiumLeaf(script);
    if (policy.type == P2MRLeafTemplate::HYBRID_DILITHIUM_SCHNORR) {
        // The hybrid leaf needs both signatures, so it is only spendable when
        // the wallet holds both keys.
        CKeyID keyid;
        const uint160 id = policy.pubkeys[0].GetID();
        std::copy(id.begin(), id.end(), keyid.begin());
        return WalletHaveDilithiumKey(wallet, keyid) && WalletHaveXOnlyKey(wallet, policy.schnorr_pubkeys[0]);
    }
    return IsXOnlyLeafSpendable(wallet, script) || IsDilithiumLeafSpendable(wallet, script);
}

bool IsP2MREntryValid(const P2MREntry& entry)
{
    if (!std::holds_alternative<WitnessV2P2MR>(entry.dest)) return false;
    // BuildP2MRTreeChecked finalizes. The built root has to equal the
    // destination program. A tree that merely builds would make IsMine
    // treat the coin as spendable, and the witness would not match.
    // BuildP2MRSigningProvider applies the same check before it inserts.
    auto builder = BuildP2MRTreeChecked(entry.tree);
    if (!builder) return false;
    return builder->GetOutput() == std::get<WitnessV2P2MR>(entry.dest);
}

bool IsP2MREntrySpendable(const CWallet& wallet, const P2MREntry& entry)
{
    if (!IsP2MREntryValid(entry)) return false;
    return std::any_of(entry.tree.begin(), entry.tree.end(), [&](const P2MRTreeLeaf& leaf) {
        return IsP2MRLeafSpendable(wallet, leaf);
    });
}

P2MREntry MetadataToEntry(const CTxDestination& dest, const UniValue& meta, const std::string& fallback_id)
{
    P2MREntry entry;
    entry.dest = dest;
    entry.script_pub_key = GetScriptForDestination(dest);

    auto safe_get_str = [&meta](const std::string& key, const std::string& fallback) -> std::string {
        if (!meta.exists(key)) return fallback;
        try { return meta[key].get_str(); } catch (...) { return fallback; }
    };

    entry.id = safe_get_str("id", fallback_id);
    entry.address = safe_get_str("address", EncodeDestination(dest));
    entry.label = safe_get_str("label", "");
    entry.state = safe_get_str("state", std::string{P2MR_STATE_CREATED});

    if (meta.exists("created_at")) {
        try { entry.created_at = meta["created_at"].getInt<int64_t>(); }
        catch (...) { entry.created_at = 0; }
    }

    if (std::holds_alternative<WitnessV2P2MR>(dest)) {
        const WitnessV2P2MR& w = std::get<WitnessV2P2MR>(dest);
        std::copy(w.begin(), w.end(), entry.merkle_root.begin());
    }

    if (meta.exists("tree") && meta["tree"].isArray()) {
        // ParseP2MRTreeChecked may also throw on UniValue type access; guard it.
        try {
            auto parsed = ParseP2MRTreeChecked(meta["tree"]);
            if (parsed) entry.tree = std::move(*parsed);
        } catch (...) {
            // Leave tree empty on corrupt metadata. BuildP2MRSigningProvider
            // skips entries whose tree fails to build, so spends from a
            // corrupt entry safely error out instead of producing wrong wit-
            // nesses.
        }
    }
    return entry;
}

} // namespace

// --- Tree parsing ----------------------------------------------------------

util::Result<std::vector<P2MRTreeLeaf>> ParseP2MRTreeChecked(const UniValue& tree)
{
    if (!tree.isArray() || tree.empty()) {
        return util::Error{Untranslated("tree must be a non-empty array")};
    }
    if (tree.size() > P2MR_CONTROL_MAX_NODE_COUNT) {
        return util::Error{Untranslated("tree has too many leaves")};
    }
    std::vector<P2MRTreeLeaf> out;
    out.reserve(tree.size());
    for (size_t i = 0; i < tree.size(); ++i) {
        const UniValue& leaf = tree[i];
        if (!leaf.isObject() || !leaf.exists("depth") || !leaf.exists("leaf_version") || !leaf.exists("script")) {
            return util::Error{Untranslated("each tree entry must contain depth, leaf_version, script")};
        }
        // UniValue's typed getters (getInt, get_str) throw on type mismatch.
        // Convert those to clean Result errors so callers (RPC and GUI) get
        // structured error messages rather than uncaught exceptions.
        int depth, leaf_version;
        std::string script_hex;
        try {
            depth = leaf["depth"].getInt<int>();
            leaf_version = leaf["leaf_version"].getInt<int>();
            script_hex = leaf["script"].get_str();
        } catch (const std::exception& e) {
            return util::Error{Untranslated(std::string("leaf field type error: ") + e.what())};
        }
        if (depth < 0 || depth > 128) return util::Error{Untranslated("depth out of range")};
        if (leaf_version < 0 || leaf_version > 255) return util::Error{Untranslated("leaf_version out of range")};
        if ((leaf_version & ~TAPROOT_LEAF_MASK) != 0) return util::Error{Untranslated("leaf_version parity bit must be unset")};
        auto script = TryParseHex<unsigned char>(script_hex);
        if (!script) return util::Error{Untranslated("script must be valid hex")};
        if (script->size() > MAX_SCRIPT_SIZE) {
            return util::Error{Untranslated("leaf script too large")};
        }

        P2MRTreeLeaf l;
        l.depth = static_cast<uint8_t>(depth);
        l.leaf_version = static_cast<uint8_t>(leaf_version);
        l.script = std::move(*script);
        out.push_back(std::move(l));
    }
    return out;
}

std::vector<P2MRTreeLeaf> ParseP2MRTreeFromUniValue(const UniValue& tree)
{
    auto res = ParseP2MRTreeChecked(tree);
    if (!res) throw JSONRPCError(RPC_INVALID_PARAMETER, util::ErrorString(res).original);
    return std::move(*res);
}

util::Result<P2MRBuilder> BuildP2MRTreeChecked(const std::vector<P2MRTreeLeaf>& leaves)
{
    if (leaves.empty()) {
        return util::Error{Untranslated("tree must contain at least one leaf")};
    }
    P2MRBuilder builder;
    for (const auto& leaf : leaves) {
        if (leaf.depth > P2MR_CONTROL_MAX_NODE_COUNT) {
            return util::Error{Untranslated("depth out of range")};
        }
        if ((leaf.leaf_version & ~TAPROOT_LEAF_MASK) != 0) {
            return util::Error{Untranslated("leaf_version parity bit must be unset")};
        }
        // Same bound the PSBT parser enforces; a larger tracked leaf would
        // make the wallet emit PSBTs that its own decoder rejects.
        if (leaf.script.size() > MAX_P2MR_LEAF_SCRIPT_SIZE) {
            return util::Error{Untranslated("leaf script is too large")};
        }
        builder.Add(leaf.depth, leaf.script, leaf.leaf_version);
    }
    if (!builder.IsValid() || !builder.IsComplete()) {
        return util::Error{Untranslated("invalid P2MR tree, verify DFS order and depths")};
    }
    builder.Finalize();
    return builder;
}

UniValue P2MRTreeToUniValue(const std::vector<P2MRTreeLeaf>& leaves)
{
    UniValue out(UniValue::VARR);
    for (const auto& leaf : leaves) out.push_back(LeafToUniValue(leaf));
    return out;
}

// --- Storage / lookup ------------------------------------------------------

std::vector<P2MREntry> ListP2MR(const CWallet& wallet)
{
    AssertLockHeld(wallet.cs_wallet);
    std::vector<P2MREntry> out;
    for (const auto& [dest, rid, raw] : wallet.ListP2MRMetadata()) {
        UniValue meta;
        if (!DecodeMetadata(raw, meta)) continue;
        out.push_back(MetadataToEntry(dest, meta, rid));
    }
    return out;
}

std::optional<P2MREntry> GetP2MR(const CWallet& wallet, const std::string& id)
{
    AssertLockHeld(wallet.cs_wallet);
    for (const auto& [dest, rid, raw] : wallet.ListP2MRMetadata()) {
        if (rid != id) continue;
        UniValue meta;
        if (!DecodeMetadata(raw, meta)) continue;
        return MetadataToEntry(dest, meta, rid);
    }
    return std::nullopt;
}

// Decoded P2MR entries stored under one destination, in storage order. A map
// lookup, not an address book scan.
static std::vector<P2MREntry> ListP2MRForDestination(const CWallet& wallet, const CTxDestination& dest)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    AssertLockHeld(wallet.cs_wallet);
    std::vector<P2MREntry> out;
    for (const auto& [entry_dest, id, raw] : wallet.ListP2MRMetadata(dest)) {
        UniValue meta;
        if (!DecodeMetadata(raw, meta)) continue;
        out.push_back(MetadataToEntry(entry_dest, meta, id));
    }
    return out;
}

std::optional<P2MREntry> GetP2MRByDestination(const CWallet& wallet, const CTxDestination& dest)
{
    AssertLockHeld(wallet.cs_wallet);
    if (!std::holds_alternative<WitnessV2P2MR>(dest)) return std::nullopt;
    // Metadata is keyed by destination, so decode only this destination's
    // rows instead of every record in the wallet.
    const auto* entries = wallet.GetP2MRMetadataForDest(dest);
    if (!entries) return std::nullopt;
    for (const auto& [rid, raw] : *entries) {
        UniValue meta;
        if (!DecodeMetadata(raw, meta)) continue;
        return MetadataToEntry(dest, meta, rid);
    }
    return std::nullopt;
}

std::optional<P2MREntry> GetP2MRByScript(const CWallet& wallet, const CScript& script)
{
    AssertLockHeld(wallet.cs_wallet);
    CTxDestination dest;
    if (!ExtractDestination(script, dest)) return std::nullopt;
    return GetP2MRByDestination(wallet, dest);
}

//! True when one Dilithium signature spends the leaf. Hybrid leaves set m
//! to 1 and are excluded: they still need the schnorr key.
static bool DilithiumLeafSpendsWithoutSchnorr(const CScript& script)
{
    const P2MRDilithiumLeafPolicy policy = ParseP2MRDilithiumLeaf(script);
    switch (policy.type) {
    case P2MRLeafTemplate::SINGLE_CHECKSIGDILITHIUM:
        return true;
    case P2MRLeafTemplate::CHECKMULTISIGDILITHIUM:
    case P2MRLeafTemplate::THRESHOLD_ACCUMULATOR:
        return policy.m == 1;
    case P2MRLeafTemplate::HYBRID_DILITHIUM_SCHNORR:
    case P2MRLeafTemplate::UNKNOWN:
        break;
    }
    std::vector<std::vector<unsigned char>> solutions;
    const TxoutType which_type = Solver(script, solutions);
    return which_type == TxoutType::DILITHIUM_PUBKEYHASH ||
           which_type == TxoutType::DILITHIUM_WITNESS_V0_KEYHASH;
}

std::optional<CKeyID> GetSingleDilithiumKeyIDForP2MR(const CWallet& wallet, const CTxDestination& dest)
{
    AssertLockHeld(wallet.cs_wallet);
    auto entry = GetP2MRByDestination(wallet, dest);
    if (!entry) return std::nullopt;
    // A message signature only proves the Dilithium key. That matches the
    // address when some leaf can be spent with that key alone: a single-key
    // leaf, a 1-of-1 threshold or checkmultisig, or a pubkey-hash leaf.
    // A hybrid leaf also needs its schnorr key, so it does not count. An OR
    // that still has a dilithium-only leaf stays signable.
    bool spendable_alone = false;
    for (const P2MRTreeLeaf& leaf : entry->tree) {
        if (leaf.leaf_version != TAPROOT_LEAF_TAPSCRIPT) continue;
        if (DilithiumLeafSpendsWithoutSchnorr(CScript{leaf.script.begin(), leaf.script.end()})) {
            spendable_alone = true;
            break;
        }
    }
    if (!spendable_alone) return std::nullopt;
    const auto key_ids = GetP2MRDilithiumKeyIDs(entry->tree);
    if (key_ids.size() != 1) return std::nullopt;
    return *key_ids.begin();
}

// --- Signing provider ------------------------------------------------------

static void AddWalletKeysForRequirements(const CWallet& wallet, const P2MRKeyRequirements& requirements, FlatSigningProvider& provider)
{
    for (ScriptPubKeyMan* spk_man : wallet.GetAllScriptPubKeyMans()) {
        for (const XOnlyPubKey& xonly_pubkey : requirements.xonly_pubkeys) {
            CKey key;
            if (auto desc_spk_man = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man)) {
                LOCK(desc_spk_man->cs_desc_man);
                if (!desc_spk_man->GetKeyByXOnly(xonly_pubkey, key)) continue;
            } else if (auto legacy_spk_man = dynamic_cast<LegacyScriptPubKeyMan*>(spk_man)) {
                if (!legacy_spk_man->GetKeyByXOnly(xonly_pubkey, key)) continue;
            } else {
                continue;
            }
            const CPubKey pubkey = key.GetPubKey();
            const CKeyID keyid = pubkey.GetID();
            provider.pubkeys.emplace(keyid, pubkey);
            provider.keys.emplace(keyid, std::move(key));
        }

        for (const CKeyID& keyid : requirements.dilithium_key_ids) {
            CDilithiumKey key;
            if (auto desc_spk_man = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man)) {
                LOCK(desc_spk_man->cs_desc_man);
                if (!desc_spk_man->GetDilithiumKey(keyid, key)) continue;
            } else if (auto legacy_spk_man = dynamic_cast<LegacyScriptPubKeyMan*>(spk_man)) {
                if (!legacy_spk_man->GetDilithiumKey(keyid, key)) continue;
            } else {
                continue;
            }
            const CDilithiumPubKey pubkey = key.GetPubKey();
            const DilithiumPKHash provider_keyid(pubkey);
            provider.dilithium_pubkeys.emplace(provider_keyid, pubkey);
            provider.dilithium_keys.emplace(provider_keyid, std::move(key));
        }
    }
}

static FlatSigningProvider BuildSigningProviderForEntries(const CWallet& wallet, const std::vector<P2MREntry>& entries)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    AssertLockHeld(wallet.cs_wallet);
    FlatSigningProvider provider;
    P2MRKeyRequirements requirements;
    for (const auto& entry : entries) {
        if (!std::holds_alternative<WitnessV2P2MR>(entry.dest)) continue;
        const WitnessV2P2MR& output{std::get<WitnessV2P2MR>(entry.dest)};
        auto builder_res = BuildP2MRTreeChecked(entry.tree);
        if (!builder_res) continue;
        // A stored tree with another root cannot spend this output, and it
        // would replace the tree of an earlier record for the same output.
        if (!(builder_res->GetOutput() == output)) continue;
        provider.p2mr_trees[output] = std::move(*builder_res);
        const auto entry_requirements = GetP2MRKeyRequirements(entry.tree);
        requirements.dilithium_key_ids.insert(entry_requirements.dilithium_key_ids.begin(), entry_requirements.dilithium_key_ids.end());
        requirements.xonly_pubkeys.insert(entry_requirements.xonly_pubkeys.begin(), entry_requirements.xonly_pubkeys.end());
    }
    AddWalletKeysForRequirements(wallet, requirements, provider);
    return provider;
}

FlatSigningProvider BuildP2MRLeafKeyProvider(const CWallet& wallet, const std::vector<P2MRTreeLeaf>& leaves)
{
    AssertLockHeld(wallet.cs_wallet);
    FlatSigningProvider provider;
    AddWalletKeysForRequirements(wallet, GetP2MRKeyRequirements(leaves), provider);
    return provider;
}

FlatSigningProvider BuildP2MRSigningProvider(const CWallet& wallet, const std::optional<std::string>& only_id)
{
    AssertLockHeld(wallet.cs_wallet);
    std::vector<P2MREntry> entries;
    for (auto& entry : ListP2MR(wallet)) {
        if (!only_id || entry.id == *only_id) entries.push_back(std::move(entry));
    }
    return BuildSigningProviderForEntries(wallet, entries);
}

FlatSigningProvider BuildP2MRSigningProviderForDestination(const CWallet& wallet, const CTxDestination& dest)
{
    AssertLockHeld(wallet.cs_wallet);
    return BuildSigningProviderForEntries(wallet, ListP2MRForDestination(wallet, dest));
}

// --- Balance helpers -------------------------------------------------------

// IsMine reaches this for every output that is not ours, and misses are not
// cached, so look up the one address book entry for the script's destination
// instead of decoding every P2MR entry. Only a WitnessV2P2MR destination can
// pass IsP2MREntryValid, and its script is the script it was extracted from.
static std::optional<P2MREntry> FindTrackedP2MREntry(const CWallet& wallet, const CScript& script)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    AssertLockHeld(wallet.cs_wallet);
    CTxDestination dest;
    if (!ExtractDestination(script, dest) || !std::holds_alternative<WitnessV2P2MR>(dest)) return std::nullopt;
    for (auto& entry : ListP2MRForDestination(wallet, dest)) {
        if (IsP2MREntryValid(entry)) return entry;
    }
    return std::nullopt;
}

bool IsTrackedP2MRScript(const CWallet& wallet, const CScript& script)
{
    return FindTrackedP2MREntry(wallet, script).has_value();
}

isminetype GetTrackedP2MRScriptIsMine(const CWallet& wallet, const CScript& script)
{
    const auto entry = FindTrackedP2MREntry(wallet, script);
    if (!entry) return ISMINE_NO;
    return IsP2MREntrySpendable(wallet, *entry) ? ISMINE_SPENDABLE : ISMINE_WATCH_ONLY;
}

static CAmount SumUnspentForScript(const CWallet& wallet, const CScript& script, int min_depth)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    AssertLockHeld(wallet.cs_wallet);
    CAmount total{0};
    for (const auto& [txid, wtx] : wallet.mapWallet) {
        if (!wtx.tx) continue;
        if (wallet.GetTxDepthInMainChain(wtx) < min_depth) continue;
        for (uint32_t n = 0; n < wtx.tx->vout.size(); ++n) {
            const CTxOut& txout = wtx.tx->vout[n];
            if (txout.scriptPubKey != script) continue;
            if (wallet.IsSpent(COutPoint(txid, n))) continue;
            total += txout.nValue;
        }
    }
    return total;
}

CAmount GetP2MREntryBalance(const CWallet& wallet, const P2MREntry& entry, int min_depth)
{
    AssertLockHeld(wallet.cs_wallet);
    return SumUnspentForScript(wallet, entry.script_pub_key, min_depth);
}

CAmount GetTrackedP2MRBalance(const CWallet& wallet, int min_depth)
{
    AssertLockHeld(wallet.cs_wallet);
    CAmount total{0};
    std::set<CScript> counted_scripts;
    for (const auto& entry : ListP2MR(wallet)) {
        if (!counted_scripts.insert(entry.script_pub_key).second) continue;
        total += SumUnspentForScript(wallet, entry.script_pub_key, min_depth);
    }
    return total;
}

// --- Create / Fund ---------------------------------------------------------

namespace {

// 0 means unknown birth (rescan from genesis) and always wins. Otherwise
// keep the earlier time so a later dump cannot shrink the next import's
// rescan window.
int64_t MergeP2MRCreatedAt(int64_t stored, int64_t incoming)
{
    if (stored <= 0 || incoming <= 0) return 0;
    return std::min(stored, incoming);
}

util::Result<P2MRCreated> CreateSingleLeafDilithiumP2MR(CWallet& wallet,
                                                        const CDilithiumPubKey& pubkey,
                                                        const std::string& label,
                                                        bool add_to_address_book = true,
                                                        std::optional<int64_t> created_at = std::nullopt)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    AssertLockHeld(wallet.cs_wallet);
    if (!pubkey.IsValid()) {
        return util::Error{Untranslated("invalid Dilithium public key")};
    }
    const CScript leaf_script = CScript() << ToByteVector(pubkey) << OP_CHECKSIGDILITHIUM;
    std::vector<P2MRTreeLeaf> leaves;
    leaves.push_back(P2MRTreeLeaf{
        /*depth=*/0,
        /*leaf_version=*/TAPROOT_LEAF_TAPSCRIPT,
        /*script=*/std::vector<unsigned char>{leaf_script.begin(), leaf_script.end()},
    });
    return CreateP2MR(wallet, leaves, label, add_to_address_book, /*allow_trivial_leaves=*/false, created_at);
}

bool StoreDilithiumKeyInWallet(CWallet& wallet, const CDilithiumKey& key)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    AssertLockHeld(wallet.cs_wallet);
    bool stored = false;
    if (wallet.IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
        for (auto* spk_man : wallet.GetAllScriptPubKeyMans()) {
            if (auto* desc = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man)) {
                if (desc->AddDilithiumKeyPubKey(key)) {
                    // Unknown birthday. Stops blockConnected from skipping
                    // pre-wallet blocks. Does not rewind a stored locator.
                    desc->UpdateTimeFirstKey(1);
                    wallet.FirstKeyTimeChanged(desc, 1);
                    stored = true;
                    break;
                }
            }
        }
    } else {
        LegacyScriptPubKeyMan* legacy = wallet.GetLegacyScriptPubKeyMan();
        if (legacy && legacy->AddDilithiumKeyPubKey(key)) {
            LOCK(legacy->cs_KeyStore);
            legacy->UpdateTimeFirstKey(1);
            stored = true;
        }
    }
    // One key can make every tracked P2MR that uses it spendable. CreateP2MR
    // only returns the script it was asked about, and a duplicate tree returns
    // before SetP2MRMetadata erases that one entry.
    if (stored) wallet.ClearIsMineCache();
    return stored;
}

util::Result<CDilithiumPubKey> GenerateWalletDilithiumPubKey(CWallet& wallet, bool internal)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    AssertLockHeld(wallet.cs_wallet);

    if (LegacyScriptPubKeyMan* legacy = wallet.GetLegacyScriptPubKeyMan()) {
        LOCK(legacy->cs_KeyStore);
        if (!legacy->CanGenerateKeys()) {
            return util::Error{Untranslated("Error: Keypool ran out, please call keypoolrefill first")};
        }
        WalletBatch batch(wallet.GetDatabase());
        CHDChain hd_chain = legacy->GetHDChain();
        CDilithiumPubKey pubkey = legacy->GenerateNewDilithiumKey(batch, hd_chain, internal);
        if (!pubkey.IsValid()) {
            return util::Error{Untranslated("Failed to generate Dilithium key")};
        }
        return pubkey;
    }

    // Descriptor wallets: derive a deterministic Dilithium key from the wallet's
    // independent PQ root (issue #354), falling back to the legacy descriptor-key
    // derivation only for pre-root wallets. Change and return keys use the
    // internal branch so they live in their own sequence (Quarks F2.5).
    auto* desc = wallet.GetDilithiumDescriptorManager(internal);
    if (!desc) {
        return util::Error{Untranslated("No ScriptPubKeyMan available for Dilithium key generation")};
    }

    // Ask for the key directly rather than for a legacy Dilithium destination:
    // that destination is refused on P2MR-only chains (issue #97), and P2MR
    // receive must keep working there. Do NOT fall back to an ephemeral
    // (non-seed-derived) key on failure: such a key would not be recoverable
    // from an HD seed backup and could silently lose funds.
    return desc->GenerateNewDilithiumKey(internal);
}

} // namespace

util::Result<P2MRCreated> CreateDilithiumP2MRReceive(CWallet& wallet,
                                                     const std::string& label,
                                                     bool add_to_address_book,
                                                     bool internal)
{
    AssertLockHeld(wallet.cs_wallet);
    auto pubkey = GenerateWalletDilithiumPubKey(wallet, internal);
    if (!pubkey) return util::Error{util::ErrorString(pubkey)};
    return CreateSingleLeafDilithiumP2MR(wallet, *pubkey, label, add_to_address_book);
}

util::Result<P2MRCreated> CreateHybridDilithiumP2MRReceive(CWallet& wallet,
                                                           const XOnlyPubKey& schnorr_pubkey,
                                                           const std::string& label,
                                                           bool add_to_address_book)
{
    AssertLockHeld(wallet.cs_wallet);
    if (!schnorr_pubkey.IsFullyValid()) {
        return util::Error{Untranslated("invalid x-only public key")};
    }
    auto pubkey = GenerateWalletDilithiumPubKey(wallet, /*internal=*/false);
    if (!pubkey) return util::Error{util::ErrorString(pubkey)};
    const CScript leaf_script = GetScriptForHybridDilithiumLeaf(*pubkey, schnorr_pubkey);
    std::vector<P2MRTreeLeaf> leaves;
    leaves.push_back(P2MRTreeLeaf{
        /*depth=*/0,
        /*leaf_version=*/TAPROOT_LEAF_TAPSCRIPT,
        /*script=*/std::vector<unsigned char>{leaf_script.begin(), leaf_script.end()},
    });
    return CreateP2MR(wallet, leaves, label, add_to_address_book);
}

util::Result<P2MRCreated> ImportDilithiumKeyAsP2MR(CWallet& wallet,
                                                   const CDilithiumKey& key,
                                                   const std::string& label,
                                                   std::optional<int64_t> created_at)
{
    AssertLockHeld(wallet.cs_wallet);
    if (wallet.IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        return util::Error{Untranslated("Cannot import private keys to a wallet with private keys disabled")};
    }
    if (!key.IsValid()) {
        return util::Error{Untranslated("Invalid Dilithium private key")};
    }
    wallet.MarkDirty();
    // Skip the store when the wallet already has the key: re-adding it through
    // a manager that does not hold it would re-insert the DB record without
    // overwrite and fail on the unique-key constraint.
    if (!WalletHaveDilithiumKey(wallet, CKeyID{key.GetPubKey().GetID()}) &&
        !StoreDilithiumKeyInWallet(wallet, key)) {
        return util::Error{Untranslated("Failed to add Dilithium key to wallet")};
    }
    return CreateSingleLeafDilithiumP2MR(wallet, key.GetPubKey(), label, /*add_to_address_book=*/true, created_at);
}

// Put the address book back to the state captured in prior_entry before a
// failed call overwrote it. No prior entry: the entry this call added is
// deleted, unless the destination is otherwise IsMine (another metadata
// entry still tracks it; DelAddressBook would refuse and alarm the user).
// Returns false when any restore step failed.
static bool RestoreAddressBookEntry(CWallet& wallet, const CTxDestination& dest,
                                    const std::optional<CAddressBookData>& prior_entry)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    AssertLockHeld(wallet.cs_wallet);
    WalletBatch batch(wallet.GetDatabase(), /*fFlushOnClose=*/false);
    bool ok = true;
    if (prior_entry && !prior_entry->IsChange()) {
        // Put back the label and purpose that were overwritten.
        ok &= wallet.SetAddressBook(dest, prior_entry->GetLabel(), prior_entry->purpose);
        if (!prior_entry->purpose) {
            // The entry had no recorded purpose (pre-purpose wallet); drop
            // the RECEIVE row this call added.
            ok &= batch.ErasePurpose(EncodeDestination(dest));
            wallet.m_address_book[dest].purpose = std::nullopt;
        }
    } else if (prior_entry) {
        // A change entry has no label and no database rows; SetAddressBook
        // added both. Remove them and put the in-memory entry back.
        const std::string dest_str = EncodeDestination(dest);
        ok &= batch.EraseName(dest_str);
        ok &= batch.ErasePurpose(dest_str);
        wallet.m_address_book[dest] = *prior_entry;
    } else if (!wallet.IsMine(dest)) {
        ok &= wallet.DelAddressBook(dest);
    }
    return ok;
}

util::Result<P2MRCreated> RecoverDilithiumKeyAsP2MR(CWallet& wallet,
                                                    DescriptorScriptPubKeyMan& manager,
                                                    const CDilithiumKey& key,
                                                    bool add_to_address_book)
{
    AssertLockHeld(wallet.cs_wallet);
    if (!key.IsValid()) {
        return util::Error{Untranslated("Invalid Dilithium private key")};
    }
    // Store the key into the manager whose sequence derived it, so that
    // manager's already-materialized check sees the index and skips it when
    // handing out new addresses. StoreDilithiumKeyInWallet would pick an
    // arbitrary manager and leave the deriving one blind to the index.
    if (!WalletHaveDilithiumKey(wallet, CKeyID{key.GetPubKey().GetID()}) &&
        !manager.AddDilithiumKeyPubKey(key)) {
        return util::Error{Untranslated("Failed to add Dilithium key to wallet")};
    }
    return CreateSingleLeafDilithiumP2MR(wallet, key.GetPubKey(), /*label=*/"", add_to_address_book);
}

// Append a rollback failure onto error. The original failure stays at the
// front. RestoreAddressBookEntry's own exception is caught here so it cannot
// replace the caller's error.
static void NoteAddressBookRollback(CWallet& wallet, const CTxDestination& dest, const std::string& address,
                                    const std::optional<CAddressBookData>& prior_entry, std::string& error)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    bool ok = false;
    std::string rollback_error;
    try {
        ok = RestoreAddressBookEntry(wallet, dest, prior_entry);
    } catch (const std::exception& ex) {
        rollback_error = ex.what();
    }
    if (ok) return;
    wallet.WalletLogPrintf("CreateP2MR: failed to fully roll back address book entry for %s\n", address);
    error += "; failed to roll back address book entry for ";
    error += address;
    if (!rollback_error.empty()) {
        error += ": ";
        error += rollback_error;
    }
}

// clang does not carry EXCLUSIVE_LOCKS_REQUIRED into a lambda.
static bilingual_str FinishStoreP2MRRecord(CWallet& wallet, const P2MRCreated& out,
                                           const std::optional<CAddressBookData>& prior_entry,
                                           bool write_address_book, std::string error)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    if (write_address_book) {
        NoteAddressBookRollback(wallet, out.dest, out.address, prior_entry, error);
    }
    return Untranslated(error);
}

// Snapshot the address book, write it when requested, then write metadata.
// SetAddressBook updates memory and can store the purpose row before the name
// write fails. SetWalletFlagWithDB throws when the flag row fails. Either
// way, put the snapshot back and keep the original error. If that rollback
// fails, append the rollback failure.
static std::optional<bilingual_str> StoreP2MRRecord(CWallet& wallet, WalletBatch& batch, const P2MRCreated& out,
                                                   const std::string& label, const std::string& metadata,
                                                   bool write_address_book)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    std::optional<CAddressBookData> prior_entry;
    if (write_address_book) {
        if (const auto* existing = wallet.FindAddressBookEntry(out.dest, /*allow_change=*/true)) {
            prior_entry = *existing;
        }
    }
    try {
        if (write_address_book && !wallet.SetAddressBook(out.dest, label, AddressPurpose::RECEIVE)) {
            return FinishStoreP2MRRecord(wallet, out, prior_entry, write_address_book,
                                         "failed to set P2MR address book entry");
        }
        if (!wallet.SetP2MRMetadata(batch, out.dest, out.id, metadata)) {
            return FinishStoreP2MRRecord(wallet, out, prior_entry, write_address_book,
                                         "failed to persist P2MR metadata");
        }
    } catch (const std::exception& e) {
        // SetWalletFlagWithDB throws. Roll the address book back and return
        // the error so CreateP2MR fails closed instead of escaping.
        return FinishStoreP2MRRecord(wallet, out, prior_entry, write_address_book, e.what());
    }
    return std::nullopt;
}

util::Result<P2MRCreated> CreateP2MR(CWallet& wallet,
                                     const std::vector<P2MRTreeLeaf>& leaves,
                                     const std::string& label,
                                     bool add_to_address_book,
                                     bool allow_trivial_leaves,
                                     std::optional<int64_t> created_at)
{
    AssertLockHeld(wallet.cs_wallet);
    if (!allow_trivial_leaves) {
        for (const auto& leaf : leaves) {
            const CScript script{leaf.script.begin(), leaf.script.end()};
            // Cosigners hold one key of an m-of-n leaf, so this is "we
            // participate", not "we can spend alone".
            if (leaf.leaf_version != TAPROOT_LEAF_TAPSCRIPT || !IsDilithiumLeafParticipating(wallet, script)) {
                return util::Error{Untranslated(
                    "P2MR tree contains a leaf the wallet does not participate in; pass allow_trivial_leaves if this is intentional")};
            }
        }
    }
    auto builder_res = BuildP2MRTreeChecked(leaves);
    if (!builder_res) return util::Error{util::ErrorString(builder_res)};
    P2MRBuilder builder = std::move(*builder_res);

    P2MRCreated out;
    out.dest = builder.GetOutput();
    out.script_pub_key = GetScriptForDestination(out.dest);
    out.address = EncodeDestination(out.dest);
    const WitnessV2P2MR& w = std::get<WitnessV2P2MR>(out.dest);
    std::copy(w.begin(), w.end(), out.merkle_root.begin());
    const int64_t ts = created_at.value_or(GetTime());

    for (const auto& entry : ListP2MRForDestination(wallet, out.dest)) {
        if (entry.script_pub_key != out.script_pub_key || !SameP2MRTree(entry.tree, leaves)) continue;
        // entry.script_pub_key comes from the record key, not the stored tree,
        // so a corrupt record can carry the right leaves in the wrong shape.
        auto stored = BuildP2MRTreeChecked(entry.tree);
        if (!stored || !(CTxDestination{stored->GetOutput()} == out.dest)) continue;
        out.id = entry.id;
        out.address = entry.address;
        out.merkle_root = entry.merkle_root;
        out.dest = entry.dest;
        const bool update_label = add_to_address_book && !label.empty() && label != entry.label;
        const int64_t restored_created_at = created_at.has_value()
                                               ? MergeP2MRCreatedAt(entry.created_at, *created_at)
                                               : entry.created_at;
        const bool update_created_at = restored_created_at != entry.created_at;
        if (update_label || update_created_at) {
            const std::string restored_label = update_label ? label : entry.label;
            WalletBatch batch(wallet.GetDatabase(), /*fFlushOnClose=*/false);
            const UniValue meta = BuildMetadataJSON(out.id, out.address, out.script_pub_key, out.merkle_root, restored_label, leaves, restored_created_at);
            if (auto error = StoreP2MRRecord(wallet, batch, out, restored_label, meta.write(), update_label)) {
                return util::Error{std::move(*error)};
            }
        }
        out.reused = true;
        return out;
    }

    out.id = NewP2MRId();
    const UniValue meta = BuildMetadataJSON(out.id, out.address, out.script_pub_key, out.merkle_root, label, leaves, ts);

    WalletBatch batch(wallet.GetDatabase(), /*fFlushOnClose=*/false);
    if (auto error = StoreP2MRRecord(wallet, batch, out, label, meta.write(), add_to_address_book)) {
        return util::Error{std::move(*error)};
    }
    return out;
}

namespace {
struct ValidatedP2MRRestore {
    std::vector<P2MRTreeLeaf> leaves;
    std::string label;
    std::optional<int64_t> created_at;
};

util::Result<ValidatedP2MRRestore> ParseP2MRRestore(const UniValue& meta)
{
    if (!meta.isObject() || !meta.exists("tree")) {
        return util::Error{Untranslated("P2MR record missing tree")};
    }
    auto leaves = ParseP2MRTreeChecked(meta["tree"]);
    if (!leaves) return util::Error{util::ErrorString(leaves)};
    auto builder_res = BuildP2MRTreeChecked(*leaves);
    if (!builder_res) return util::Error{util::ErrorString(builder_res)};

    const CTxDestination dest = builder_res->GetOutput();
    const CScript spk = GetScriptForDestination(dest);
    const std::string address = EncodeDestination(dest);
    const WitnessV2P2MR& w = std::get<WitnessV2P2MR>(dest);
    uint256 root;
    std::copy(w.begin(), w.end(), root.begin());

    if (meta.exists("address")) {
        if (!meta["address"].isStr()) return util::Error{Untranslated("P2MR address must be a string")};
        if (meta["address"].get_str() != address) {
            return util::Error{Untranslated("P2MR address does not match reconstructed tree")};
        }
    }
    if (meta.exists("merkle_root")) {
        if (!meta["merkle_root"].isStr()) return util::Error{Untranslated("P2MR merkle_root must be a string")};
        if (meta["merkle_root"].get_str() != HexStr(root)) {
            return util::Error{Untranslated("P2MR merkle_root does not match reconstructed tree")};
        }
    }
    if (meta.exists("scriptPubKey")) {
        if (!meta["scriptPubKey"].isStr()) return util::Error{Untranslated("P2MR scriptPubKey must be a string")};
        if (meta["scriptPubKey"].get_str() != HexStr(spk)) {
            return util::Error{Untranslated("P2MR scriptPubKey does not match reconstructed tree")};
        }
    }

    ValidatedP2MRRestore validated{std::move(*leaves), "", std::nullopt};
    if (meta.exists("label")) {
        if (!meta["label"].isStr()) return util::Error{Untranslated("P2MR label must be a string")};
        validated.label = meta["label"].get_str();
    }
    if (meta.exists("created_at")) {
        if (!meta["created_at"].isNum()) return util::Error{Untranslated("P2MR created_at must be a number")};
        try {
            const int64_t ts = meta["created_at"].getInt<int64_t>();
            if (ts < 0) return util::Error{Untranslated("P2MR created_at is out of range")};
            validated.created_at = ts;
        } catch (const std::exception&) {
            return util::Error{Untranslated("P2MR created_at is out of range")};
        }
    } else {
        // Missing birth time means unknown. Persist 0 so the following
        // rescan starts at genesis instead of TIMESTAMP_WINDOW before now.
        validated.created_at = 0;
    }
    return validated;
}
} // namespace

util::Result<void> ValidateP2MRRestore(const UniValue& meta)
{
    auto validated = ParseP2MRRestore(meta);
    if (!validated) return util::Error{util::ErrorString(validated)};
    return {};
}

util::Result<P2MRCreated> RestoreP2MR(CWallet& wallet, const UniValue& meta)
{
    AssertLockHeld(wallet.cs_wallet);
    auto validated = ParseP2MRRestore(meta);
    if (!validated) return util::Error{util::ErrorString(validated)};
    return CreateP2MR(wallet, validated->leaves, validated->label, /*add_to_address_book=*/true,
                      /*allow_trivial_leaves=*/true, validated->created_at);
}

util::Result<std::vector<P2MRCreated>> ImportP2MROutputsFromPSBT(CWallet& wallet, const PartiallySignedTransaction& psbt)
{
    AssertLockHeld(wallet.cs_wallet);
    if (psbt.tx->vout.size() != psbt.outputs.size()) {
        return util::Error{Untranslated("PSBT output metadata does not match the transaction outputs")};
    }
    struct Pending {
        std::vector<P2MRTreeLeaf> leaves;
    };
    std::vector<Pending> pending;
    pending.reserve(psbt.outputs.size());
    for (size_t i = 0; i < psbt.outputs.size(); ++i) {
        const PSBTOutput& output = psbt.outputs[i];
        if (output.m_p2mr_tree.empty()) continue;
        int version{0};
        std::vector<unsigned char> program;
        if (!psbt.tx->vout[i].scriptPubKey.IsWitnessProgram(version, program) ||
            version != 2 || program.size() != WitnessV2P2MR::SIZE) {
            return util::Error{Untranslated("P2MR output metadata attached to a non-P2MR output")};
        }
        Pending row;
        row.leaves.reserve(output.m_p2mr_tree.size());
        for (const auto& [depth, leaf_ver, script] : output.m_p2mr_tree) {
            row.leaves.push_back(P2MRTreeLeaf{depth, leaf_ver, script});
        }
        auto built = BuildP2MRTreeChecked(row.leaves);
        if (!built) return util::Error{util::ErrorString(built)};
        const WitnessV2P2MR tree_output = built->GetOutput();
        const uint256 tree_program{std::vector<unsigned char>(tree_output.begin(), tree_output.end())};
        if (tree_program != uint256{program}) {
            return util::Error{Untranslated("Output P2MR tree does not match the output's witness program")};
        }
        if (!output.m_p2mr_merkle_root.IsNull() && output.m_p2mr_merkle_root != uint256{program}) {
            return util::Error{Untranslated("Output P2MR merkle root does not match the output's witness program")};
        }
        pending.push_back(std::move(row));
    }
    std::vector<P2MRCreated> created;
    created.reserve(pending.size());
    for (const Pending& row : pending) {
        UniValue meta(UniValue::VOBJ);
        meta.pushKV("tree", P2MRTreeToUniValue(row.leaves));
        auto restored = RestoreP2MR(wallet, meta);
        if (!restored) return util::Error{util::ErrorString(restored)};
        created.push_back(std::move(*restored));
    }
    return created;
}

util::Result<P2MRFunded> FundP2MR(CWallet& wallet,
                                  const std::vector<P2MRTreeLeaf>& leaves,
                                  CAmount amount,
                                  const std::string& label,
                                  bool subtract_fee_from_amount,
                                  const CCoinControl& coin_control,
                                  bool allow_trivial_leaves)
{
    AssertLockHeld(wallet.cs_wallet);
    if (wallet.IsLocked()) {
        return util::Error{_("Wallet is locked")};
    }

    // CreateP2MR overwrites any existing label for the destination, and the
    // rollback below must know whether the address-book entry predates this
    // call: a user may have labelled the destination without tracking it as
    // a P2MR tree, and deleting that entry would also wipe its destdata.
    std::optional<CAddressBookData> prior_entry;
    {
        auto tree_res = BuildP2MRTreeChecked(leaves);
        if (!tree_res) return util::Error{util::ErrorString(tree_res)};
        if (const auto* entry = wallet.FindAddressBookEntry(tree_res->GetOutput(), /*allow_change=*/true)) {
            prior_entry = *entry;
        }
    }

    auto created_res = CreateP2MR(wallet, leaves, label, /*add_to_address_book=*/true, allow_trivial_leaves);
    if (!created_res) return util::Error{util::ErrorString(created_res)};
    P2MRCreated created = std::move(*created_res);

    std::vector<CRecipient> recipients{{created.dest, amount, subtract_fee_from_amount}};
    auto tx_res = CreateTransaction(wallet, recipients, /*change_pos=*/-1, coin_control, /*sign=*/true);
    if (!tx_res) {
        // Funding failed, so drop what this call just created instead of
        // leaving an orphaned tree and address-book row behind (Quarks
        // F2.9). A pre-existing tree that CreateP2MR reused stays, and a
        // pre-existing address-book entry is restored rather than deleted.
        if (!created.reused) {
            WalletBatch batch(wallet.GetDatabase(), /*fFlushOnClose=*/false);
            bool rollback_ok = wallet.EraseP2MRMetadata(batch, created.dest, created.id);
            rollback_ok &= RestoreAddressBookEntry(wallet, created.dest, prior_entry);
            if (!rollback_ok) {
                wallet.WalletLogPrintf("FundP2MR: failed to fully roll back P2MR entry for %s\n", created.address);
            }
        }
        return util::Error{util::ErrorString(tx_res)};
    }

    wallet.CommitTransaction(tx_res->tx, /*value_map=*/{}, /*orderForm=*/{});

    P2MRFunded out;
    out.created = std::move(created);
    out.txid = tx_res->tx->GetHash();
    out.fee = tx_res->fee;
    return out;
}

// --- Spend / sign / test ---------------------------------------------------

util::Result<P2MRSpendUnsigned> CreateP2MRSpend(CWallet& wallet,
                                                const std::string& p2mr_id,
                                                const CTxDestination& to_dest,
                                                CAmount send_amount,
                                                std::optional<CAmount> fee,
                                                const std::optional<CTxDestination>& change_dest)
{
    AssertLockHeld(wallet.cs_wallet);
    if (!IsValidDestination(to_dest)) {
        return util::Error{Untranslated("invalid destination address")};
    }
    if (send_amount <= 0) {
        return util::Error{Untranslated("send amount must be positive")};
    }
    if (!MoneyRange(send_amount)) {
        return util::Error{Untranslated("amount out of range")};
    }
    if (fee) {
        if (*fee < 0) {
            return util::Error{Untranslated("fee must be non-negative")};
        }
        if (!MoneyRange(*fee) || send_amount > MAX_MONEY - *fee) {
            return util::Error{Untranslated("amount out of range")};
        }
    }

    auto entry = GetP2MR(wallet, p2mr_id);
    if (!entry) return util::Error{Untranslated("unknown p2mr_id")};

    const CScript& target_spk = entry->script_pub_key;
    const CTxOut change_prototype{0, target_spk};
    const int64_t measured_input_vsize = CalculateMaximumSignedInputSize(change_prototype, &wallet, /*coin_control=*/nullptr);
    // Conservative single-leaf Dilithium5 P2MR input size (~7,889 WU / 16 = 494 vB) when the
    // leaf script cannot be sized statically (for example custom/external leaves).
    static constexpr int64_t FALLBACK_P2MR_INPUT_VSIZE{494};
    const int64_t est_input_vsize = measured_input_vsize > 0 ? measured_input_vsize : FALLBACK_P2MR_INPUT_VSIZE;
    const CScript to_spk = GetScriptForDestination(to_dest);
    const size_t to_out_size = GetSerializeSize(CTxOut{send_amount, to_spk}, PROTOCOL_VERSION);
    const size_t change_out_size = GetSerializeSize(change_prototype, PROTOCOL_VERSION);
    const CFeeRate auto_feerate = std::max({GetRequiredFeeRate(wallet),
                                            wallet.chain().mempoolMinFee(),
                                            GetMinimumFeeRate(wallet, CCoinControl{}, /*feeCalc=*/nullptr)});
    const auto required_fee_for_inputs = [&](size_t num_inputs) -> CAmount {
        if (fee) return *fee;
        const size_t est_vsize = 11 + GetSizeOfCompactSize(num_inputs) + num_inputs * static_cast<size_t>(est_input_vsize) + to_out_size + change_out_size;
        return std::max<CAmount>(1000, auto_feerate.GetFee(est_vsize));
    };

    std::vector<std::pair<COutPoint, CAmount>> selected;
    CAmount input_amount{0};
    CAmount selected_fee{required_fee_for_inputs(1)};
    for (const auto& [txid, wtx] : wallet.mapWallet) {
        if (!wtx.tx) continue;
        if (wallet.GetTxDepthInMainChain(wtx) <= 0) continue;
        if (wallet.IsTxImmatureCoinBase(wtx)) continue;
        for (uint32_t n = 0; n < wtx.tx->vout.size(); ++n) {
            const CTxOut& txout = wtx.tx->vout[n];
            if (txout.scriptPubKey != target_spk) continue;
            const COutPoint outpoint{txid, n};
            if (wallet.IsSpent(outpoint)) continue;
            if (wallet.IsLockedCoin(outpoint)) continue;
            selected.emplace_back(outpoint, txout.nValue);
            input_amount += txout.nValue;
            selected_fee = required_fee_for_inputs(selected.size());
            if (!MoneyRange(selected_fee) || send_amount > MAX_MONEY - selected_fee) {
                return util::Error{Untranslated("amount out of range")};
            }
            if (input_amount >= send_amount + selected_fee) break;
        }
        if (!selected.empty() && input_amount >= send_amount + selected_fee) break;
    }
    if (selected.empty()) return util::Error{Untranslated("no spendable P2MR UTXO found")};

    const CAmount target_amount = send_amount + selected_fee;
    const CAmount change = input_amount - target_amount;
    if (change < 0) return util::Error{Untranslated("insufficient P2MR UTXO amount")};

    P2MRSpendUnsigned out;
    out.input = selected.front().first;
    out.inputs.reserve(selected.size());
    for (const auto& selected_input : selected) {
        out.tx.vin.emplace_back(selected_input.first);
        out.inputs.push_back(selected_input.first);
    }
    out.tx.vout.emplace_back(send_amount, GetScriptForDestination(to_dest));

    // Quantum change must clear the same bar as the automatic swap in
    // CreateTransaction: the P2MR dust threshold plus what spending the
    // change later will cost at the discard feerate. The old flat 546-sat
    // gate minted change that cost more to spend than it was worth. The
    // spent entry's own script stands in for the future change output: the
    // dust threshold only depends on the 34-byte scriptPubKey, and a fresh
    // single-leaf change spend costs at most what this entry's spend does.
    const CFeeRate discard_feerate = GetDiscardRate(wallet);
    CAmount min_viable_change = GetDustThreshold(change_prototype, discard_feerate);
    const int64_t change_spend_size = measured_input_vsize;
    if (change_spend_size > 0) {
        min_viable_change = std::max(min_viable_change, discard_feerate.GetFee(change_spend_size) + 1);
    }
    if (change > min_viable_change) {
        // Change from a P2MR spend stays quantum-safe (Quarks F2.4); a bech32
        // change output would move the remainder onto an ECDSA script.
        // A caller can pass a change address when this wallet cannot derive one.
        CTxDestination change_out;
        if (change_dest) {
            if (!IsValidDestination(*change_dest)) {
                return util::Error{Untranslated("invalid change address")};
            }
            change_out = *change_dest;
        } else {
            auto generated = wallet.GetNewChangeDestination(OutputType::P2MR);
            if (!generated) return util::Error{util::ErrorString(generated)};
            change_out = *generated;
        }
        out.tx.vout.emplace_back(change, GetScriptForDestination(change_out));
        out.has_change = true;
        out.change_amount = change;
    }

    out.p2mr_id = p2mr_id;
    out.input_amount = input_amount;
    out.effective_fee = input_amount - send_amount - out.change_amount;
    return out;
}

util::Result<P2MRSpendSigned> SignP2MRTransaction(const CWallet& wallet,
                                                  const CMutableTransaction& tx_in,
                                                  const std::optional<std::string>& only_id)
{
    AssertLockHeld(wallet.cs_wallet);
    P2MRSpendSigned out;
    out.tx = tx_in;

    std::map<COutPoint, Coin> coins;
    for (const CTxIn& txin : out.tx.vin) coins[txin.prevout];
    wallet.chain().findCoins(coins);

    FlatSigningProvider p2mr_provider = BuildP2MRSigningProvider(wallet, only_id);

    // First let wallet sign any non-P2MR inputs (e.g. legacy/segwit change being consolidated).
    std::map<int, bilingual_str> ignored_errors;
    wallet.SignTransaction(out.tx, coins, SIGHASH_DEFAULT, ignored_errors);

    std::vector<CTxOut> spent_outputs;
    spent_outputs.reserve(out.tx.vin.size());
    for (const CTxIn& txin : out.tx.vin) {
        const auto coin_it = coins.find(txin.prevout);
        spent_outputs.push_back(coin_it != coins.end() && !coin_it->second.IsSpent() ? coin_it->second.out : CTxOut{});
    }
    PrecomputedTransactionData txdata;
    txdata.Init(out.tx, std::move(spent_outputs), /*force=*/true);

    bool complete = true;
    for (unsigned int i = 0; i < out.tx.vin.size(); ++i) {
        auto it = coins.find(out.tx.vin[i].prevout);
        if (it == coins.end() || it->second.IsSpent()) continue;
        std::vector<std::vector<unsigned char>> solutions;
        if (Solver(it->second.out.scriptPubKey, solutions) != TxoutType::WITNESS_V2_P2MR) continue;

        SignatureData sigdata = DataFromTransaction(out.tx, i, it->second.out);
        MutableTransactionSignatureCreator creator(out.tx, i, it->second.out.nValue, &txdata, SIGHASH_DEFAULT);
        if (ProduceSignature(p2mr_provider, creator, it->second.out.scriptPubKey, sigdata)) {
            UpdateInput(out.tx.vin[i], sigdata);
            continue;
        }

        // Fallback for no-argument scripts such as OP_TRUE. Only report completion
        // after verifying the assembled witness against the actual transaction.
        bool fallback_ok = false;
        if (!solutions.empty() && solutions[0].size() == WitnessV2P2MR::SIZE) {
            const WitnessV2P2MR p2mr_output{solutions[0]};
            P2MRSpendData spenddata;
            if (p2mr_provider.GetP2MRSpendData(p2mr_output, spenddata) && !spenddata.scripts.empty()) {
                const auto& [script_key, control_blocks] = *spenddata.scripts.begin();
                const auto& [script, leaf_version] = script_key;
                if (leaf_version == TAPROOT_LEAF_TAPSCRIPT && !control_blocks.empty()) {
                    out.tx.vin[i].scriptSig.clear();
                    out.tx.vin[i].scriptWitness.stack.clear();
                    out.tx.vin[i].scriptWitness.stack.emplace_back(script.begin(), script.end());
                    out.tx.vin[i].scriptWitness.stack.push_back(*control_blocks.begin());
                    std::vector<CTxOut> spent_outputs;
                    spent_outputs.reserve(out.tx.vin.size());
                    for (const CTxIn& txin : out.tx.vin) {
                        const auto coin_it = coins.find(txin.prevout);
                        spent_outputs.push_back(coin_it != coins.end() && !coin_it->second.IsSpent() ? coin_it->second.out : CTxOut{});
                    }
                    PrecomputedTransactionData txdata;
                    txdata.Init(out.tx, std::move(spent_outputs), /*force=*/true);
                    const CTransaction tx_const{out.tx};
                    TransactionSignatureChecker checker(&tx_const, i, it->second.out.nValue, txdata, MissingDataBehavior::FAIL);
                    fallback_ok = VerifyScript(out.tx.vin[i].scriptSig, it->second.out.scriptPubKey, &out.tx.vin[i].scriptWitness, STANDARD_SCRIPT_VERIFY_FLAGS, checker);
                    if (!fallback_ok) out.tx.vin[i].scriptWitness.stack.clear();
                }
            }
        }
        if (!fallback_ok) complete = false;
    }

    out.complete = complete;
    return out;
}

P2MRMempoolAccept TestP2MRTransaction(CWallet& wallet, const CMutableTransaction& tx)
{
    CTransactionRef tx_ref = MakeTransactionRef(tx);
    std::string err_string;
    const bool allowed = wallet.chain().testMempoolAccept(tx_ref, /*max_tx_fee=*/wallet.m_default_max_tx_fee,
                                                          err_string);

    P2MRMempoolAccept out;
    out.txid = tx_ref->GetHash();
    out.allowed = allowed;
    if (!allowed) out.reject_reason = err_string;
    return out;
}

} // namespace wallet

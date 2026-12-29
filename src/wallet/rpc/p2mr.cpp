// Copyright (c) 2026 The BTQ Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <chain.h>
#include <consensus/amount.h>
#include <core_io.h>
#include <interfaces/chain.h>
#include <key_io.h>
#include <primitives/transaction.h>
#include <rpc/server.h>
#include <rpc/util.h>
#include <script/script.h>
#include <uint256.h>
#include <univalue.h>
#include <util/strencodings.h>
#include <util/translation.h>
#include <wallet/coincontrol.h>
#include <wallet/p2mr.h>
#include <wallet/rpc/util.h>
#include <wallet/wallet.h>

using interfaces::FoundBlock;

namespace wallet {

namespace {
void RescanWallet(CWallet& wallet, const WalletRescanReserver& reserver, int64_t time_begin)
{
    const int64_t scanned_time = wallet.RescanFromTime(time_begin, reserver, /*update=*/true);
    if (wallet.IsAbortingRescan()) {
        throw JSONRPCError(RPC_MISC_ERROR, "Rescan aborted by user.");
    }
    if (scanned_time > time_begin) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Rescan was unable to fully rescan the blockchain. Some transactions may be missing.");
    }
}

UniValue EntryToJSON(const P2MREntry& entry)
{
    UniValue meta(UniValue::VOBJ);
    meta.pushKV("id", entry.id);
    meta.pushKV("address", entry.address);
    meta.pushKV("scriptPubKey", HexStr(entry.script_pub_key));
    meta.pushKV("merkle_root", HexStr(entry.merkle_root));
    meta.pushKV("created_at", entry.created_at);
    meta.pushKV("label", entry.label);
    meta.pushKV("state", entry.state);
    meta.pushKV("tree", P2MRTreeToUniValue(entry.tree));
    meta.pushKV("wallet_address", EncodeDestination(entry.dest));
    return meta;
}
} // namespace

RPCHelpMan getnewp2mraddress()
{
    return RPCHelpMan{
        "getnewp2mraddress",
        "\nCreate and store a new wallet-managed P2MR destination.\n"
        "The normal Dilithium receive path is getnewdilithiumaddress. This RPC is for custom trees.\n"
        "Leaves are rejected unless the wallet holds at least one key in a recognised Dilithium\n"
        "template (including createdilithiummultisig's accumulator leaf) or allow_trivial_leaves is\n"
        "true (regtest and tests only).\n"
        "The tree is stored only in this wallet's database. Restoring from the seed does\n"
        "not recreate it, and recoverdilithiumkeys rebuilds a single-leaf program, which\n"
        "is a different address. A legacy dumpwallet file writes the tree as a p2mr\n"
        "record and importwallet restores that address. Descriptor wallets cannot use\n"
        "dumpwallet; use backupwallet, or listp2mr and importp2mr.\n",
        {
            {"tree", RPCArg::Type::ARR, RPCArg::Optional::NO, "P2MR tree leaves in DFS order", std::vector<RPCArg>{}, RPCArgOptions{}},
            {"label", RPCArg::Type::STR, RPCArg::Default{""}, "Optional label"},
            {"allow_trivial_leaves", RPCArg::Type::BOOL, RPCArg::Default{false}, "Allow leaves outside known wallet-spendable Dilithium templates. Tests only."},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR, "address", "Generated P2MR address"},
                {RPCResult::Type::STR, "p2mr_id", "Wallet-local metadata id"},
                {RPCResult::Type::STR_HEX, "scriptPubKey", "P2MR scriptPubKey"},
                {RPCResult::Type::STR_HEX, "merkle_root", "P2MR merkle root"},
            }},
        RPCExamples{
            HelpExampleCli("getnewdilithiumaddress", "")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            const auto leaves = ParseP2MRTreeFromUniValue(request.params[0]);
            const std::string label = request.params[1].isNull() ? "" : LabelFromValue(request.params[1]);
            const bool allow_trivial = !request.params[2].isNull() && request.params[2].get_bool();

            LOCK(pwallet->cs_wallet);
            auto created = CreateP2MR(*pwallet, leaves, label, /*add_to_address_book=*/true, allow_trivial);
            if (!created) {
                throw JSONRPCError(RPC_WALLET_ERROR, util::ErrorString(created).original);
            }

            UniValue out(UniValue::VOBJ);
            out.pushKV("address", created->address);
            out.pushKV("p2mr_id", created->id);
            out.pushKV("scriptPubKey", HexStr(created->script_pub_key));
            out.pushKV("merkle_root", HexStr(created->merkle_root));
            return out;
        },
    };
}

RPCHelpMan getnewhybridp2mraddress()
{
    return RPCHelpMan{
        "getnewhybridp2mraddress",
        "\nCreate and store an opt-in hybrid P2MR destination whose single leaf requires\n"
        "both a Dilithium signature and a BIP340 (schnorr) signature to spend.\n"
        "The wallet generates a fresh Dilithium key; the x-only key is supplied by the\n"
        "caller and may belong to this wallet or an external cosigner.\n"
        "Although the Dilithium key is seed-derived, the leaf pairing it with the\n"
        "x-only key lives only in this wallet's database. Restoring from the seed\n"
        "does not recreate the address. recoverdilithiumkeys rebuilds the single-leaf\n"
        "program for that index, which is a different address. A legacy dumpwallet\n"
        "file includes the tree as a p2mr record, and importwallet restores that\n"
        "same address. Descriptor wallets cannot use dumpwallet; use backupwallet,\n"
        "or listp2mr and importp2mr.\n",
        {
            {"xonly_pubkey", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "32-byte BIP340 x-only public key, hex encoded"},
            {"label", RPCArg::Type::STR, RPCArg::Default{""}, "Optional label"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR, "address", "Generated P2MR address"},
                {RPCResult::Type::STR, "p2mr_id", "Wallet-local metadata id"},
                {RPCResult::Type::STR_HEX, "scriptPubKey", "P2MR scriptPubKey"},
                {RPCResult::Type::STR_HEX, "merkle_root", "P2MR merkle root"},
            }},
        RPCExamples{HelpExampleCli("getnewhybridp2mraddress", "\"<64 hex characters>\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            const std::string pubkey_hex = request.params[0].get_str();
            if (!IsHex(pubkey_hex)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "xonly_pubkey must be hex");
            }
            const std::vector<unsigned char> pubkey_bytes = ParseHex(pubkey_hex);
            if (pubkey_bytes.size() != 32) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "xonly_pubkey must be 32 bytes");
            }
            const XOnlyPubKey xonly{Span<const unsigned char>{pubkey_bytes}};
            if (!xonly.IsFullyValid()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "xonly_pubkey is not a valid BIP340 public key");
            }
            const std::string label = request.params[1].isNull() ? "" : LabelFromValue(request.params[1]);

            LOCK(pwallet->cs_wallet);
            auto created = CreateHybridDilithiumP2MRReceive(*pwallet, xonly, label);
            if (!created) {
                throw JSONRPCError(RPC_WALLET_ERROR, util::ErrorString(created).original);
            }

            UniValue out(UniValue::VOBJ);
            out.pushKV("address", created->address);
            out.pushKV("p2mr_id", created->id);
            out.pushKV("scriptPubKey", HexStr(created->script_pub_key));
            out.pushKV("merkle_root", HexStr(created->merkle_root));
            return out;
        },
    };
}

RPCHelpMan sendtop2mr()
{
    return RPCHelpMan{
        "sendtop2mr",
        "\nCreate a wallet-tracked P2MR destination and send funds to it.\n"
        "Leaves outside known wallet-spendable Dilithium templates are rejected unless\n"
        "allow_trivial_leaves is true. Prefer getnewdilithiumaddress for ordinary receive.\n"
        "The tree is stored only in this wallet's database. Restoring from the seed does\n"
        "not recreate it, and recoverdilithiumkeys rebuilds a single-leaf program, which\n"
        "is a different address. A legacy dumpwallet file writes the tree as a p2mr\n"
        "record and importwallet restores that address. Descriptor wallets cannot use\n"
        "dumpwallet; use backupwallet, or listp2mr and importp2mr.\n",
        {
            {"tree", RPCArg::Type::ARR, RPCArg::Optional::NO, "P2MR tree leaves in DFS order", std::vector<RPCArg>{}, RPCArgOptions{}},
            {"amount", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Amount to send"},
            {"label", RPCArg::Type::STR, RPCArg::Default{""}, "Optional label"},
            {"comment", RPCArg::Type::STR, RPCArg::Default{""}, "Wallet comment"},
            {"comment_to", RPCArg::Type::STR, RPCArg::Default{""}, "Wallet comment-to"},
            {"subtractfeefromamount", RPCArg::Type::BOOL, RPCArg::Default{false}, "Subtract fee from amount"},
            {"allow_trivial_leaves", RPCArg::Type::BOOL, RPCArg::Default{false}, "Allow leaves outside known wallet-spendable Dilithium templates. Tests only."},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "txid", "Funding transaction id"},
            {RPCResult::Type::STR, "address", "P2MR destination"},
            {RPCResult::Type::STR, "p2mr_id", "Stored metadata id"},
        }},
        RPCExamples{HelpExampleCli("getnewdilithiumaddress", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            const auto leaves = ParseP2MRTreeFromUniValue(request.params[0]);
            const CAmount amount = AmountFromValue(request.params[1]);
            const std::string label = request.params[2].isNull() ? "" : LabelFromValue(request.params[2]);
            const bool subtract_fee = request.params[5].isNull() ? false : request.params[5].get_bool();
            const bool allow_trivial = !request.params[6].isNull() && request.params[6].get_bool();

            LOCK(pwallet->cs_wallet);
            EnsureWalletIsUnlocked(*pwallet);

            CCoinControl coin_control;
            auto funded = FundP2MR(*pwallet, leaves, amount, label, subtract_fee, coin_control, allow_trivial);
            if (!funded) {
                const std::string msg = util::ErrorString(funded).original;
                const std::string lower = ToLower(msg);
                if (lower.find("insufficient") != std::string::npos || lower.find("no spendable") != std::string::npos) {
                    throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, msg);
                }
                throw JSONRPCError(RPC_WALLET_ERROR, msg);
            }

            UniValue out(UniValue::VOBJ);
            out.pushKV("txid", funded->txid.GetHex());
            out.pushKV("address", funded->created.address);
            out.pushKV("p2mr_id", funded->created.id);
            return out;
        },
    };
}

RPCHelpMan listp2mr()
{
    return RPCHelpMan{
        "listp2mr",
        "\nList wallet P2MR metadata entries.\n",
        {},
        RPCResult{
            RPCResult::Type::ARR, "", "",
            {{
                RPCResult::Type::OBJ, "", "",
                {
                    {RPCResult::Type::STR, "id", "Wallet-local metadata id"},
                    {RPCResult::Type::STR, "address", "P2MR address"},
                    {RPCResult::Type::STR_HEX, "scriptPubKey", "P2MR scriptPubKey"},
                    {RPCResult::Type::STR_HEX, "merkle_root", "P2MR merkle root"},
                    {RPCResult::Type::NUM, "created_at", "Creation UNIX timestamp"},
                    {RPCResult::Type::STR, "label", "Address label"},
                    {RPCResult::Type::STR, "state", "Metadata state"},
                    {RPCResult::Type::ARR, "tree", "Tree leaves in DFS order", {
                        {RPCResult::Type::OBJ, "", "", {
                            {RPCResult::Type::NUM, "depth", "Leaf depth"},
                            {RPCResult::Type::NUM, "leaf_version", "Leaf version"},
                            {RPCResult::Type::STR_HEX, "script", "Leaf script hex"},
                        }},
                    }},
                    {RPCResult::Type::STR, "wallet_address", "Wallet destination string"},
                }
            }}
        },
        RPCExamples{HelpExampleCli("listp2mr", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            LOCK(pwallet->cs_wallet);
            UniValue out(UniValue::VARR);
            for (const auto& entry : ListP2MR(*pwallet)) {
                out.push_back(EntryToJSON(entry));
            }
            return out;
        },
    };
}

RPCHelpMan getp2mrinfo()
{
    return RPCHelpMan{
        "getp2mrinfo",
        "\nGet one P2MR metadata entry by id.\n",
        {{"p2mr_id", RPCArg::Type::STR, RPCArg::Optional::NO, "P2MR metadata id"}},
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR, "id", "Wallet-local metadata id"},
                {RPCResult::Type::STR, "address", "P2MR address"},
                {RPCResult::Type::STR_HEX, "scriptPubKey", "P2MR scriptPubKey"},
                {RPCResult::Type::STR_HEX, "merkle_root", "P2MR merkle root"},
                {RPCResult::Type::NUM, "created_at", "Creation UNIX timestamp"},
                {RPCResult::Type::STR, "label", "Address label"},
                {RPCResult::Type::STR, "state", "Metadata state"},
                {RPCResult::Type::ARR, "tree", "Tree leaves in DFS order", {
                    {RPCResult::Type::OBJ, "", "", {
                        {RPCResult::Type::NUM, "depth", "Leaf depth"},
                        {RPCResult::Type::NUM, "leaf_version", "Leaf version"},
                        {RPCResult::Type::STR_HEX, "script", "Leaf script hex"},
                    }},
                }},
                {RPCResult::Type::STR, "wallet_address", "Wallet destination string"},
            }
        },
        RPCExamples{HelpExampleCli("getp2mrinfo", "\"abcd1234\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            LOCK(pwallet->cs_wallet);
            auto entry = GetP2MR(*pwallet, request.params[0].get_str());
            if (!entry) throw JSONRPCError(RPC_INVALID_PARAMETER, "unknown p2mr_id");
            return EntryToJSON(*entry);
        },
    };
}

RPCHelpMan createp2mrspend()
{
    return RPCHelpMan{
        "createp2mrspend",
        "\nCreate an unsigned transaction spending a wallet-tracked P2MR output.\n",
        {
            {"p2mr_id", RPCArg::Type::STR, RPCArg::Optional::NO, "P2MR metadata id"},
            {"to_address", RPCArg::Type::STR, RPCArg::Optional::NO, "Recipient address"},
            {"amount", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Recipient amount"},
            {"fee", RPCArg::Type::AMOUNT, RPCArg::Optional::OMITTED, "Fixed fee amount. Omit to auto-size based on the selected inputs and wallet fee rate."},
            {"change_address", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "Change address. Omit to use a new P2MR address from this wallet."},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "hex", "Unsigned raw transaction"},
            {RPCResult::Type::STR_HEX, "txid", "Unsigned txid"},
            {RPCResult::Type::STR, "p2mr_id", "P2MR metadata id used"},
            {RPCResult::Type::STR_HEX, "input_txid", "Selected P2MR input txid"},
            {RPCResult::Type::NUM, "input_vout", "Selected P2MR input vout"},
            {RPCResult::Type::ARR, "inputs", "Selected P2MR inputs", {
                {RPCResult::Type::OBJ, "", "", {
                    {RPCResult::Type::STR_HEX, "txid", "Input txid"},
                    {RPCResult::Type::NUM, "vout", "Input vout"},
                }},
            }},
            {RPCResult::Type::STR_AMOUNT, "input_amount", "Total selected P2MR input amount"},
            {RPCResult::Type::STR_AMOUNT, "effective_fee", "Actual transaction fee after change and dust handling"},
            {RPCResult::Type::STR_AMOUNT, "change_amount", "Change amount, or 0 when change is dust and added to fee"},
        }},
        RPCExamples{HelpExampleCli("createp2mrspend", "\"abcd1234\" \"" + EXAMPLE_ADDRESS[0] + "\" 0.5")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            const std::string p2mr_id = request.params[0].get_str();
            const CTxDestination to_dest = DecodeDestination(request.params[1].get_str());
            const CAmount send_amount = AmountFromValue(request.params[2]);
            const std::optional<CAmount> fee = request.params[3].isNull()
                ? std::nullopt
                : std::optional<CAmount>{AmountFromValue(request.params[3])};
            std::optional<CTxDestination> change_dest;
            if (request.params.size() > 4 && !request.params[4].isNull()) {
                change_dest = DecodeDestination(request.params[4].get_str());
                if (!IsValidDestination(*change_dest)) {
                    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "invalid change address");
                }
            }

            LOCK(pwallet->cs_wallet);
            auto spend = CreateP2MRSpend(*pwallet, p2mr_id, to_dest, send_amount, fee, change_dest);
            if (!spend) {
                // Map common errors to specific RPC codes for backwards compatibility.
                const std::string msg = util::ErrorString(spend).original;
                if (msg.find("invalid destination") != std::string::npos) {
                    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, msg);
                }
                if (msg.find("unknown p2mr_id") != std::string::npos) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, msg);
                }
                if (msg.find("insufficient") != std::string::npos || msg.find("no spendable") != std::string::npos) {
                    throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, msg);
                }
                throw JSONRPCError(RPC_WALLET_ERROR, msg);
            }

            UniValue out(UniValue::VOBJ);
            out.pushKV("hex", EncodeHexTx(CTransaction(spend->tx)));
            out.pushKV("txid", CTransaction(spend->tx).GetHash().GetHex());
            out.pushKV("p2mr_id", spend->p2mr_id);
            out.pushKV("input_txid", spend->input.hash.GetHex());
            out.pushKV("input_vout", (uint64_t)spend->input.n);
            UniValue inputs(UniValue::VARR);
            for (const COutPoint& input : spend->inputs) {
                UniValue input_obj(UniValue::VOBJ);
                input_obj.pushKV("txid", input.hash.GetHex());
                input_obj.pushKV("vout", (uint64_t)input.n);
                inputs.push_back(std::move(input_obj));
            }
            out.pushKV("inputs", std::move(inputs));
            out.pushKV("input_amount", ValueFromAmount(spend->input_amount));
            out.pushKV("effective_fee", ValueFromAmount(spend->effective_fee));
            out.pushKV("change_amount", ValueFromAmount(spend->change_amount));
            return out;
        },
    };
}

RPCHelpMan signp2mrtransaction()
{
    return RPCHelpMan{
        "signp2mrtransaction",
        "\nSign/finalize P2MR inputs in a raw transaction using wallet metadata.\n",
        {
            {"hexstring", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Raw tx hex"},
            {"p2mr_id", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "Optional metadata id filter"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "hex", "Signed transaction hex"},
            {RPCResult::Type::BOOL, "complete", "Whether all P2MR inputs are finalized"},
        }},
        RPCExamples{HelpExampleCli("signp2mrtransaction", "\"rawhex\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            CMutableTransaction mtx;
            if (!DecodeHexTx(mtx, request.params[0].get_str(), /*try_no_witness=*/true, /*try_witness=*/true)) {
                throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "TX decode failed");
            }

            LOCK(pwallet->cs_wallet);
            const std::optional<std::string> only_id = request.params[1].isNull()
                ? std::nullopt
                : std::optional<std::string>(request.params[1].get_str());

            auto signed_res = SignP2MRTransaction(*pwallet, mtx, only_id);
            if (!signed_res) {
                throw JSONRPCError(RPC_WALLET_ERROR, util::ErrorString(signed_res).original);
            }

            UniValue out(UniValue::VOBJ);
            out.pushKV("hex", EncodeHexTx(CTransaction(signed_res->tx)));
            out.pushKV("complete", signed_res->complete);
            return out;
        },
    };
}

RPCHelpMan importp2mr()
{
    return RPCHelpMan{
        "importp2mr",
        "\nImport P2MR metadata from listp2mr-shaped JSON so custom trees can be restored\n"
        "on descriptor wallets (dumpwallet is legacy-only). Keys must already be in the wallet\n"
        "if the tree needs them. Trivial anyone-can-spend leaves are allowed here because this\n"
        "is a restore, not a new destination.\n"
        "Seed-only recovery does not rebuild hybrid or multi-leaf trees.\n",
        {
            {"entries", RPCArg::Type::ARR, RPCArg::Optional::NO, "Array of P2MR entries (listp2mr output or objects with a tree field)",
                {
                    {"", RPCArg::Type::OBJ, RPCArg::Optional::OMITTED, "",
                        {
                            {"tree", RPCArg::Type::ARR, RPCArg::Optional::NO, "P2MR tree leaves in DFS order",
                                {
                                    {"leaf", RPCArg::Type::OBJ, RPCArg::Optional::OMITTED, "",
                                        {
                                            {"depth", RPCArg::Type::NUM, RPCArg::Optional::NO, "Leaf depth"},
                                            {"leaf_version", RPCArg::Type::NUM, RPCArg::Optional::NO, "Leaf version"},
                                            {"script", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Leaf script hex"},
                                        }},
                                }},
                            {"label", RPCArg::Type::STR, RPCArg::Default{""}, "Optional label"},
                            {"address", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "Expected address; import fails if the tree does not match"},
                            {"merkle_root", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "Expected merkle root"},
                            {"scriptPubKey", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "Expected scriptPubKey"},
                            {"created_at", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "Original creation time used as the rescan start"},
                        }},
                }},
        },
        RPCResult{
            RPCResult::Type::ARR, "", "",
            {{
                RPCResult::Type::OBJ, "", "",
                {
                    {RPCResult::Type::STR, "address", "Restored P2MR address"},
                    {RPCResult::Type::STR, "p2mr_id", "Wallet-local metadata id"},
                }
            }}
        },
        RPCExamples{HelpExampleCli("importp2mr", "'[{\"tree\":[{\"depth\":0,\"leaf_version\":192,\"script\":\"7551\"}]}]'")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            if (!request.params[0].isArray()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "entries must be an array");
            }

            WalletRescanReserver reserver(*pwallet);
            if (!reserver.reserve()) {
                throw JSONRPCError(RPC_WALLET_ERROR, "Wallet is currently rescanning. Abort existing rescan or wait.");
            }

            UniValue out(UniValue::VARR);
            std::optional<int64_t> time_begin;
            std::vector<UniValue> metas;
            for (const UniValue& entry : request.params[0].getValues()) {
                if (!entry.isObject() || !entry.exists("tree")) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "each entry must be an object with a tree field");
                }
                auto valid = ValidateP2MRRestore(entry);
                if (!valid) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, util::ErrorString(valid).original);
                }
                metas.push_back(entry);
                if (!entry.exists("created_at")) {
                    time_begin = 0;
                } else if (!time_begin || *time_begin != 0) {
                    const int64_t ts = entry["created_at"].getInt<int64_t>();
                    if (!time_begin || ts < *time_begin) time_begin = ts;
                }
            }
            const int64_t rescan_from = time_begin.value_or(0);
            {
                auto& chain = pwallet->chain();
                if (chain.havePruned()) {
                    int height{0};
                    const bool found{chain.findFirstBlockWithTimeAndHeight(rescan_from - TIMESTAMP_WINDOW, 0, FoundBlock().height(height))};
                    const uint256 tip_hash{WITH_LOCK(pwallet->cs_wallet, return pwallet->GetLastBlockHash())};
                    if (found && !chain.hasBlocks(tip_hash, height)) {
                        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("Pruned blocks from height %d required to import keys. Use RPC call getblockchaininfo to determine your pruned height.", height));
                    }
                }
            }
            {
                LOCK(pwallet->cs_wallet);
                for (const UniValue& meta : metas) {
                    auto created = RestoreP2MR(*pwallet, meta);
                    if (!created) {
                        throw JSONRPCError(RPC_WALLET_ERROR, util::ErrorString(created).original);
                    }
                    UniValue row(UniValue::VOBJ);
                    row.pushKV("address", created->address);
                    row.pushKV("p2mr_id", created->id);
                    out.push_back(std::move(row));
                }
            }
            RescanWallet(*pwallet, reserver, rescan_from);
            pwallet->MarkDirty();
            return out;
        },
    };
}

RPCHelpMan testp2mrtransaction()
{
    return RPCHelpMan{
        "testp2mrtransaction",
        "\nRun a mempool-accept dry run for a raw transaction.\n",
        {
            {"hexstring", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Raw tx hex"},
        },
        RPCResult{
            RPCResult::Type::ARR, "", "",
            {{
                RPCResult::Type::OBJ, "", "",
                {
                    {RPCResult::Type::STR_HEX, "txid", "Tested transaction id"},
                    {RPCResult::Type::BOOL, "allowed", "Whether mempool would accept"},
                    {RPCResult::Type::STR, "reject-reason", /*optional=*/true, "Reject reason when not allowed"},
                }
            }}
        },
        RPCExamples{HelpExampleCli("testp2mrtransaction", "\"rawhex\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            CMutableTransaction mtx;
            if (!DecodeHexTx(mtx, request.params[0].get_str(), /*try_no_witness=*/true, /*try_witness=*/true)) {
                throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "TX decode failed");
            }

            auto accept = TestP2MRTransaction(*pwallet, mtx);

            UniValue result(UniValue::VARR);
            UniValue entry(UniValue::VOBJ);
            entry.pushKV("txid", accept.txid.GetHex());
            entry.pushKV("allowed", accept.allowed);
            if (!accept.allowed) entry.pushKV("reject-reason", accept.reject_reason);
            result.push_back(entry);
            return result;
        },
    };
}

} // namespace wallet

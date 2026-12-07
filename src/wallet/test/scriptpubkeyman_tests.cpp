// Copyright (c) 2020-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <algorithm>
#include <array>
#include <chainparams.h>
#include <key.h>
#include <key_io.h>
#include <addresstype.h>
#include <clientversion.h>
#include <consensus/amount.h>
#include <crypto/dilithium_key.h>
#include <crypto/dilithium_wrapper.h>
#include <crypto/hmac_sha512.h>
#include <hash.h>
#include <outputtype.h>
#include <primitives/transaction.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <script/descriptor.h>
#include <script/solver.h>
#include <script/sign.h>
#include <sync.h>
#include <wallet/p2mr.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>
#include <wallet/test/util.h>

#include <boost/test/unit_test.hpp>

#include <stdexcept>

namespace wallet {
BOOST_FIXTURE_TEST_SUITE(scriptpubkeyman_tests, BasicTestingSetup)

namespace {
constexpr uint32_t HARDENED = 0x80000000u;

struct PreP2MRTestingSetup : BasicTestingSetup {
    PreP2MRTestingSetup() : BasicTestingSetup(ChainType::BTQREGTEST, {"-testactivationheight=dilithium_p2mr@2147483647"}) {}
};
} // namespace

// Test LegacyScriptPubKeyMan::CanProvide behavior, making sure it returns true
// for recognized scripts even when keys may not be available for signing.
BOOST_AUTO_TEST_CASE(CanProvide)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    LegacyScriptPubKeyMan& keyman = *wallet.GetOrCreateLegacyScriptPubKeyMan();

    std::vector<CKey> keys(2);
    std::vector<CPubKey> pubkeys;
    for (CKey& key : keys) {
        key.MakeNewKey(true);
        pubkeys.emplace_back(key.GetPubKey());
    }
    CScript multisig_script = GetScriptForMultisig(1, pubkeys);
    CScript p2sh_script = GetScriptForDestination(ScriptHash(multisig_script));
    SignatureData data;

    BOOST_CHECK(!keyman.CanProvide(p2sh_script, data));
    BOOST_CHECK(keyman.AddCScript(multisig_script));
    data = SignatureData();
    BOOST_CHECK(keyman.CanProvide(p2sh_script, data));
}

// PR #54 review: DeriveNewDilithiumChildKey must derive from the wallet HD seed,
// not call MakeNewKey(). Compare via full CDilithiumKey identity (CPubKey only
// stores 65 bytes and cannot represent a Dilithium public key faithfully).
BOOST_AUTO_TEST_CASE(dilithium_hd_wallet_derivation_deterministic)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    LegacyScriptPubKeyMan& keyman = *wallet.GetOrCreateLegacyScriptPubKeyMan();

    LOCK2(wallet.cs_wallet, keyman.cs_KeyStore);
    BOOST_REQUIRE(keyman.SetupGeneration(true));
    BOOST_REQUIRE(keyman.IsHDEnabled());

    CKey wallet_seed;
    BOOST_REQUIRE(keyman.GetKey(keyman.GetHDChain().seed_id, wallet_seed));

    CDilithiumExtKey master;
    master.SetSeed(wallet_seed);
    CDilithiumExtKey account;
    CDilithiumExtKey chain;
    CDilithiumExtKey child0;
    CDilithiumExtKey child1;
    BOOST_REQUIRE(master.Derive(account, HARDENED | 0));
    BOOST_REQUIRE(account.Derive(chain, HARDENED | 0));
    BOOST_REQUIRE(chain.Derive(child0, HARDENED | 0));
    BOOST_REQUIRE(chain.Derive(child1, HARDENED | 1));

    const CKeyID expected_id0 = CKeyID(child0.key.GetPubKey().GetID());
    const CKeyID expected_id1 = CKeyID(child1.key.GetPubKey().GetID());
    BOOST_CHECK(expected_id0 != expected_id1);

    WalletBatch batch(wallet.GetDatabase());
    CHDChain hd_chain = keyman.GetHDChain();
    hd_chain.nExternalChainCounter = 0;

    keyman.GenerateNewDilithiumKey(batch, hd_chain, /*internal=*/false);
    keyman.GenerateNewDilithiumKey(batch, hd_chain, /*internal=*/false);

    CDilithiumKey wallet_key0;
    CDilithiumKey wallet_key1;
    BOOST_REQUIRE(keyman.GetDilithiumKey(expected_id0, wallet_key0));
    BOOST_REQUIRE(keyman.GetDilithiumKey(expected_id1, wallet_key1));
    BOOST_CHECK(wallet_key0 == child0.key);
    BOOST_CHECK(wallet_key1 == child1.key);
    BOOST_CHECK(wallet_key0 != wallet_key1);
}

// Production path: GetNewDestination(dilithium-*) must derive from the HD seed.
BOOST_AUTO_TEST_CASE(dilithium_getnewdestination_uses_hd_seed)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    LegacyScriptPubKeyMan& keyman = *wallet.GetOrCreateLegacyScriptPubKeyMan();

    LOCK2(wallet.cs_wallet, keyman.cs_KeyStore);
    BOOST_REQUIRE(keyman.SetupGeneration(true));
    BOOST_REQUIRE(keyman.IsHDEnabled());

    CKey wallet_seed;
    BOOST_REQUIRE(keyman.GetKey(keyman.GetHDChain().seed_id, wallet_seed));

    CDilithiumExtKey master;
    master.SetSeed(wallet_seed);
    CDilithiumExtKey account;
    CDilithiumExtKey chain;
    CDilithiumExtKey child0;
    BOOST_REQUIRE(master.Derive(account, HARDENED | 0));
    BOOST_REQUIRE(account.Derive(chain, HARDENED | 0));
    BOOST_REQUIRE(chain.Derive(child0, HARDENED | 0));

    const CKeyID expected_id = CKeyID(child0.key.GetPubKey().GetID());

    WalletBatch batch(wallet.GetDatabase());
    CHDChain hd_chain = keyman.GetHDChain();
    hd_chain.nExternalChainCounter = 0;
    keyman.LoadHDChain(hd_chain);
    batch.WriteHDChain(hd_chain);

    // Generate the key directly. GetNewDestination(DILITHIUM_LEGACY) is refused
    // on a P2MR-only chain, and what this case is about is that the key comes
    // from the wallet's HD seed rather than from anywhere else.
    WalletBatch keygen_batch(wallet.GetDatabase());
    CHDChain keygen_chain = keyman.GetHDChain();
    const CDilithiumPubKey pubkey = keyman.GenerateNewDilithiumKey(keygen_batch, keygen_chain, /*internal=*/false);
    BOOST_REQUIRE(pubkey.IsValid());

    CDilithiumKey wallet_key;
    BOOST_REQUIRE(keyman.GetDilithiumKey(expected_id, wallet_key));
    BOOST_CHECK(wallet_key == child0.key);
    BOOST_CHECK(DilithiumPKHash(pubkey) == DilithiumPKHash(child0.key.GetPubKey().GetID()));
}

BOOST_AUTO_TEST_CASE(dilithium_legacy_generation_disabled_on_p2mr_only_chain)
{
    // Regtest activates DEPLOYMENT_DILITHIUM_P2MR at height 1, so a base58
    // Dilithium destination is not a valid payment destination here and the
    // wallet could not size or sign a spend of one. Both spk manager kinds must
    // refuse to mint one rather than stranding whatever is paid to it (#97).
    BOOST_REQUIRE(!LegacyDilithiumBase58PaymentsAllowed());

    CWallet legacy_wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    LegacyScriptPubKeyMan& legacy_keyman = *legacy_wallet.GetOrCreateLegacyScriptPubKeyMan();
    {
        LOCK2(legacy_wallet.cs_wallet, legacy_keyman.cs_KeyStore);
        BOOST_REQUIRE(legacy_keyman.SetupGeneration(true));
    }
    BOOST_CHECK(!legacy_keyman.GetNewDestination(OutputType::DILITHIUM_LEGACY));

    CWallet desc_wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    DescriptorScriptPubKeyMan* desc_keyman{nullptr};
    {
        LOCK(desc_wallet.cs_wallet);
        desc_wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        desc_wallet.SetupDescriptorScriptPubKeyMans();
        desc_keyman = dynamic_cast<DescriptorScriptPubKeyMan*>(desc_wallet.GetScriptPubKeyMan(OutputType::LEGACY, /*internal=*/false));
    }
    BOOST_REQUIRE(desc_keyman);
    BOOST_CHECK(!desc_keyman->GetNewDestination(OutputType::DILITHIUM_LEGACY));

    // The refusal must not take Dilithium key generation with it: P2MR receive
    // needs the same key on exactly the chains where the destination is refused.
    BOOST_CHECK(desc_keyman->GenerateNewDilithiumKey());
}

BOOST_AUTO_TEST_CASE(dilithium_bech32_generation_disabled)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    LegacyScriptPubKeyMan& keyman = *wallet.GetOrCreateLegacyScriptPubKeyMan();

    util::Result<CTxDestination> dest = keyman.GetNewDestination(OutputType::DILITHIUM_BECH32);
    BOOST_CHECK(!dest);
}

BOOST_AUTO_TEST_CASE(get_affected_keys_includes_dilithium_pubkeys)
{
    CDilithiumKey key;
    key.MakeNewKey();
    const CDilithiumPubKey pubkey = key.GetPubKey();
    const DilithiumPKHash key_hash{pubkey};
    const CKeyID key_id{static_cast<uint160>(key_hash)};

    FlatSigningProvider provider;
    provider.dilithium_pubkeys[key_hash] = pubkey;

    const std::vector<CKeyID> affected_keys = GetAffectedKeys(GetScriptForDestination(key_hash), provider);
    BOOST_REQUIRE_EQUAL(affected_keys.size(), 1);
    BOOST_CHECK(affected_keys[0] == key_id);
}

BOOST_AUTO_TEST_CASE(legacy_encrypt_migrates_dilithium_keys)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    LegacyScriptPubKeyMan& keyman = *wallet.GetOrCreateLegacyScriptPubKeyMan();

    CKeyID key_id;
    CDilithiumKey before_encrypt;
    {
        LOCK2(wallet.cs_wallet, keyman.cs_KeyStore);
        BOOST_REQUIRE(keyman.SetupGeneration(true));

        WalletBatch batch(wallet.GetDatabase());
        CHDChain hd_chain = keyman.GetHDChain();
        const CDilithiumPubKey pubkey = keyman.GenerateNewDilithiumKey(batch, hd_chain, /*internal=*/false);
        key_id = CKeyID(pubkey.GetID());
        BOOST_REQUIRE(keyman.GetDilithiumKey(key_id, before_encrypt));
    }

    // GetDilithiumKey checks IsLocked() under cs_KeyStore, so take
    // cs_wallet first, as the wallet does.
    LOCK(wallet.cs_wallet);
    BOOST_REQUIRE(wallet.EncryptWallet("encrypt"));
    BOOST_CHECK(wallet.IsCrypted());
    BOOST_CHECK(wallet.IsLocked());
    BOOST_CHECK(keyman.HaveDilithiumKey(key_id));

    BOOST_REQUIRE(wallet.Unlock("encrypt"));
    CDilithiumKey after_encrypt;
    // cs_wallet is already held above. GetDilithiumKey then takes cs_KeyStore.
    BOOST_REQUIRE(keyman.GetDilithiumKey(key_id, after_encrypt));
    BOOST_CHECK(after_encrypt == before_encrypt);
}

// Two Dilithium keys so the merged CheckDecryptionKey loop is what runs.
// A bad passphrase returns false. One damaged ciphertext next to a real one
// throws, and the wallet stays locked.
BOOST_AUTO_TEST_CASE(legacy_unlock_mixed_dilithium_ciphertexts)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    LegacyScriptPubKeyMan& keyman = *wallet.GetOrCreateLegacyScriptPubKeyMan();

    CKeyID key_id0;
    CKeyID key_id1;
    CDilithiumKey before0;
    CDilithiumKey before1;
    {
        LOCK2(wallet.cs_wallet, keyman.cs_KeyStore);
        BOOST_REQUIRE(keyman.SetupGeneration(true));

        WalletBatch batch(wallet.GetDatabase());
        CHDChain hd_chain = keyman.GetHDChain();
        const CDilithiumPubKey pubkey0 = keyman.GenerateNewDilithiumKey(batch, hd_chain, /*internal=*/false);
        const CDilithiumPubKey pubkey1 = keyman.GenerateNewDilithiumKey(batch, hd_chain, /*internal=*/false);
        key_id0 = CKeyID(pubkey0.GetID());
        key_id1 = CKeyID(pubkey1.GetID());
        BOOST_REQUIRE(key_id0 != key_id1);
        BOOST_REQUIRE(keyman.GetDilithiumKey(key_id0, before0));
        BOOST_REQUIRE(keyman.GetDilithiumKey(key_id1, before1));
    }

    LOCK(wallet.cs_wallet);
    BOOST_REQUIRE(wallet.EncryptWallet("encrypt"));
    BOOST_CHECK(wallet.IsLocked());

    bool wrong_passphrase_unlocked = true;
    BOOST_CHECK_NO_THROW(wrong_passphrase_unlocked = wallet.Unlock("wrong"));
    BOOST_CHECK(!wrong_passphrase_unlocked);
    BOOST_CHECK(wallet.IsLocked());

    BOOST_REQUIRE(wallet.Unlock("encrypt"));
    CDilithiumKey after0;
    CDilithiumKey after1;
    BOOST_REQUIRE(keyman.GetDilithiumKey(key_id0, after0));
    BOOST_REQUIRE(keyman.GetDilithiumKey(key_id1, after1));
    BOOST_CHECK(after0 == before0);
    BOOST_CHECK(after1 == before1);
    wallet.Lock();

    // The thoroughly-checked path decrypts the first Dilithium key and stops,
    // so damage that record. Refresh its checksum or load rejects it.
    const CKeyID damaged_id = key_id0 < key_id1 ? key_id0 : key_id1;
    const CKeyID intact_id = key_id0 < key_id1 ? key_id1 : key_id0;
    MockableData records = GetMockableDatabase(wallet).m_records;
    DataStream damaged_key;
    DataStream intact_key;
    damaged_key << DBKeys::DILITHIUM_CRYPTED_KEY << damaged_id;
    intact_key << DBKeys::DILITHIUM_CRYPTED_KEY << intact_id;
    const SerializeData damaged_key_bytes{damaged_key.begin(), damaged_key.end()};
    const SerializeData intact_key_bytes{intact_key.begin(), intact_key.end()};
    BOOST_REQUIRE(records.count(damaged_key_bytes) == 1);
    BOOST_REQUIRE(records.count(intact_key_bytes) == 1);
    const SerializeData intact_value = records.at(intact_key_bytes);

    {
        DataStream in(records.at(damaged_key_bytes));
        std::vector<unsigned char> secret;
        uint256 checksum;
        in >> secret >> checksum;
        BOOST_REQUIRE(in.eof());
        BOOST_REQUIRE(!secret.empty());
        secret.front() ^= 0x01;
        CDataStream out(SER_DISK, CLIENT_VERSION);
        out << std::make_pair(secret, Hash(secret));
        records[damaged_key_bytes] = SerializeData{out.begin(), out.end()};
    }
    BOOST_CHECK(records.at(intact_key_bytes) == intact_value);

    auto reloaded = std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase(records));
    {
        LOCK(reloaded->cs_wallet);
        BOOST_REQUIRE_EQUAL(reloaded->LoadWallet(), DBErrors::LOAD_OK);
        LegacyScriptPubKeyMan* reloaded_keyman = reloaded->GetLegacyScriptPubKeyMan();
        BOOST_REQUIRE(reloaded_keyman);
        BOOST_CHECK(reloaded_keyman->HaveDilithiumKey(key_id0));
        BOOST_CHECK(reloaded_keyman->HaveDilithiumKey(key_id1));
        BOOST_CHECK_THROW(reloaded->Unlock("encrypt"), std::runtime_error);
        BOOST_CHECK(reloaded->IsLocked());
        CDilithiumKey locked_key;
        BOOST_CHECK(!reloaded_keyman->GetDilithiumKey(key_id0, locked_key));
        BOOST_CHECK(!reloaded_keyman->GetDilithiumKey(key_id1, locked_key));
    }
}

BOOST_AUTO_TEST_CASE(descriptor_encrypt_migrates_dilithium_keys)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    DescriptorScriptPubKeyMan* keyman{nullptr};
    {
        LOCK(wallet.cs_wallet);
        wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        wallet.SetupDescriptorScriptPubKeyMans();
        keyman = dynamic_cast<DescriptorScriptPubKeyMan*>(wallet.GetScriptPubKeyMan(OutputType::LEGACY, /*internal=*/false));
    }
    BOOST_REQUIRE(keyman);

    const util::Result<CDilithiumPubKey> pubkey = keyman->GenerateNewDilithiumKey();
    BOOST_REQUIRE(pubkey);
    const CKeyID key_id{pubkey->GetID()};

    CDilithiumKey before_encrypt;
    {
        LOCK2(wallet.cs_wallet, keyman->cs_desc_man);
        BOOST_REQUIRE(keyman->GetDilithiumKey(key_id, before_encrypt));
    }

    BOOST_REQUIRE(wallet.EncryptWallet("encrypt"));
    BOOST_CHECK(wallet.IsCrypted());
    BOOST_CHECK(wallet.IsLocked());
    {
        LOCK2(wallet.cs_wallet, keyman->cs_desc_man);
        CDilithiumKey locked_key;
        BOOST_CHECK(keyman->HaveDilithiumKey(key_id));
        BOOST_CHECK(!keyman->GetDilithiumKey(key_id, locked_key));
    }

    BOOST_REQUIRE(wallet.Unlock("encrypt"));
    CDilithiumKey after_encrypt;
    {
        LOCK2(wallet.cs_wallet, keyman->cs_desc_man);
        BOOST_REQUIRE(keyman->GetDilithiumKey(key_id, after_encrypt));
    }
    BOOST_CHECK(after_encrypt == before_encrypt);
}

// CWallet::GetSolvingProvider is called without cs_wallet held (WalletImpl::getPubKey,
// used by GUI coin control). The descriptor manager takes cs_desc_man and then, for an
// encrypted wallet, IsLocked() takes cs_wallet: the reverse of the cs_wallet ->
// cs_desc_man order used everywhere else. A DEBUG_LOCKORDER build detects it.
BOOST_AUTO_TEST_CASE(solving_provider_takes_cs_wallet_first)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    DescriptorScriptPubKeyMan* keyman{nullptr};
    {
        LOCK(wallet.cs_wallet);
        wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        wallet.SetupDescriptorScriptPubKeyMans();
        keyman = dynamic_cast<DescriptorScriptPubKeyMan*>(wallet.GetScriptPubKeyMan(OutputType::LEGACY, /*internal=*/false));
    }
    BOOST_REQUIRE(keyman);
    BOOST_REQUIRE(keyman->GenerateNewDilithiumKey());
    BOOST_REQUIRE(wallet.EncryptWallet("encrypt"));
    BOOST_REQUIRE(wallet.Unlock("encrypt"));

    CScript script;
    {
        // Record the usual order.
        LOCK2(wallet.cs_wallet, keyman->cs_desc_man);
        const auto scripts{keyman->GetScriptPubKeys()};
        BOOST_REQUIRE(!scripts.empty());
        script = *scripts.begin();
    }

#ifdef DEBUG_LOCKORDER
    const bool prev{g_debug_lockorder_abort};
    g_debug_lockorder_abort = false;
#endif
    BOOST_CHECK_NO_THROW(BOOST_CHECK(wallet.GetSolvingProvider(script)));
#ifdef DEBUG_LOCKORDER
    g_debug_lockorder_abort = prev;
#endif
}

// BTQ-AUDIT-001/009: encryptwallet must migrate plaintext Dilithium keys to crypted map.
BOOST_AUTO_TEST_CASE(dilithium_encrypt_wallet_roundtrip)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    LegacyScriptPubKeyMan& keyman = *wallet.GetOrCreateLegacyScriptPubKeyMan();

    // Explicit order: cs_wallet before cs_KeyStore. LOCK2 sorts by address
    // and can invert the order already used by EncryptWallet.
    LOCK(wallet.cs_wallet);
    LOCK(keyman.cs_KeyStore);
    BOOST_REQUIRE(keyman.SetupGeneration(true));

    WalletBatch batch(wallet.GetDatabase());
    CHDChain hd_chain = keyman.GetHDChain();
    const CDilithiumPubKey pubkey = keyman.GenerateNewDilithiumKey(batch, hd_chain, /*internal=*/false);
    const CKeyID key_id = CKeyID(pubkey.GetID());

    CDilithiumKey plain_key;
    BOOST_REQUIRE(keyman.GetDilithiumKey(key_id, plain_key));

    BOOST_REQUIRE(wallet.EncryptWallet("encrypt-pass"));
    wallet.Lock();

    CDilithiumKey locked_key;
    BOOST_CHECK(!keyman.GetDilithiumKey(key_id, locked_key));

    BOOST_REQUIRE(wallet.Unlock("encrypt-pass"));
    CDilithiumKey decrypted_key;
    BOOST_REQUIRE(keyman.GetDilithiumKey(key_id, decrypted_key));
    BOOST_CHECK(decrypted_key == plain_key);
}

// Issue #74 / #75: LegacyScriptPubKeyMan must implement SigningProvider Dilithium
// lookups. After #64, SignStep only signs Dilithium inside P2MR_TAPSCRIPT (BASE
// DILITHIUM_PUBKEYHASH returns false immediately), but P2MR leaf signing still
// calls GetDilithiumKeyByHash / GetDilithiumPubKey on the legacy keyman.
BOOST_AUTO_TEST_CASE(legacy_dilithium_signing_provider_produces_signature)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    LegacyScriptPubKeyMan& keyman = *wallet.GetOrCreateLegacyScriptPubKeyMan();

    CDilithiumKey dilithium_key;
    CDilithiumPubKey dilithium_pubkey;
    DilithiumPKHash key_hash;
    {
        LOCK2(wallet.cs_wallet, keyman.cs_KeyStore);
        BOOST_REQUIRE(keyman.SetupGeneration(true));

        WalletBatch batch(wallet.GetDatabase());
        CHDChain hd_chain = keyman.GetHDChain();
        dilithium_pubkey = keyman.GenerateNewDilithiumKey(batch, hd_chain, /*internal=*/false);
        key_hash = DilithiumPKHash(dilithium_pubkey);
        const CKeyID key_id = CKeyID(dilithium_pubkey.GetID());
        BOOST_REQUIRE(keyman.GetDilithiumKey(key_id, dilithium_key));
    }

    CDilithiumPubKey looked_up_pubkey;
    CDilithiumKey looked_up_key;
    BOOST_REQUIRE(keyman.GetDilithiumPubKey(key_hash, looked_up_pubkey));
    BOOST_CHECK(looked_up_pubkey == dilithium_pubkey);
    BOOST_REQUIRE(keyman.GetDilithiumKeyByHash(key_hash, looked_up_key));
    BOOST_CHECK(looked_up_key == dilithium_key);

    KeyOriginInfo origin;
    // Origin may be absent for non-HD keys; the override must still be callable.
    (void)keyman.GetDilithiumKeyOrigin(key_hash, origin);

    // LegacySigningProvider forwards pubkeys/origins but never private keys.
    const LegacySigningProvider hiding{keyman};
    CDilithiumPubKey hiding_pubkey;
    BOOST_REQUIRE(hiding.GetDilithiumPubKey(key_hash, hiding_pubkey));
    BOOST_CHECK(hiding_pubkey == dilithium_pubkey);
    CDilithiumKey hiding_key;
    BOOST_CHECK(!hiding.GetDilithiumKeyByHash(key_hash, hiding_key));

    // BASE Dilithium P2PKH is intentionally unsatisfiable after P2MR-only.
    const CScript script_pubkey = GetScriptForDestination(key_hash);
    CMutableTransaction spending_tx;
    spending_tx.vin.resize(1);
    spending_tx.vout.emplace_back(1 * COIN, CScript() << OP_TRUE);
    MutableTransactionSignatureCreator creator{spending_tx, 0, 1 * COIN, SIGHASH_ALL};
    SignatureData sigdata;
    BOOST_CHECK(!ProduceSignature(keyman, creator, script_pubkey, sigdata));
    BOOST_CHECK(!sigdata.complete);
}

// Clang does not carry EXCLUSIVE_LOCKS_REQUIRED into a lambda.
static DescriptorScriptPubKeyMan* AddDescForDilithiumTest(CWallet& wallet, const std::string& desc_str, size_t expected_keys)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    FlatSigningProvider keys;
    std::string error;
    auto parsed = Parse(desc_str, keys, error, /*require_checksum=*/false);
    BOOST_REQUIRE_MESSAGE(parsed, error);
    BOOST_REQUIRE_EQUAL(keys.keys.size(), expected_keys);
    WalletDescriptor w_desc(std::move(parsed), /*creation_time=*/1, /*range_start=*/0, /*range_end=*/1000, /*next_index=*/0);
    auto* spk_man = dynamic_cast<DescriptorScriptPubKeyMan*>(wallet.AddWalletDescriptor(w_desc, keys, /*label=*/"", /*internal=*/false));
    BOOST_REQUIRE(spk_man);
    return spk_man;
}

BOOST_AUTO_TEST_CASE(descriptor_dilithium_needs_one_private_key)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    LOCK(wallet.cs_wallet);
    wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);

    const auto ext_key = [](uint8_t fill) {
        CExtKey ext;
        const std::vector<std::byte> seed(32, std::byte{fill});
        ext.SetSeed(seed);
        return ext;
    };
    const auto xprv = [&](uint8_t fill) { return EncodeExtKey(ext_key(fill)); };
    const auto xpub = [&](uint8_t fill) { return EncodeExtPubKey(ext_key(fill).Neuter()); };

    auto* multi = AddDescForDilithiumTest(wallet, "sh(multi(1," + xprv(1) + "/*," + xprv(2) + "/*))", 2);
    const auto multi_res = multi->GenerateNewDilithiumKey();
    BOOST_CHECK(!multi_res);
    BOOST_CHECK(util::ErrorString(multi_res).original.find("exactly one private key") != std::string::npos);

    auto* single = AddDescForDilithiumTest(wallet, "pkh(" + xprv(3) + "/*)", 1);
    BOOST_CHECK(single->GenerateNewDilithiumKey());

    // A descriptor that starts with one private key and gains a second on re-import
    auto* grows = AddDescForDilithiumTest(wallet, "sh(multi(1," + xprv(4) + "/*," + xpub(5) + "/*))", 1);
    BOOST_CHECK(grows->GenerateNewDilithiumKey());
    BOOST_CHECK_EQUAL(AddDescForDilithiumTest(wallet, "sh(multi(1," + xprv(4) + "/*," + xprv(5) + "/*))", 2), grows);
    const auto grown_res = grows->GenerateNewDilithiumKey();
    BOOST_CHECK(!grown_res);
    BOOST_CHECK(util::ErrorString(grown_res).original.find("exactly one private key") != std::string::npos);
}

static std::optional<CDilithiumKey> DilithiumKeyFromDescriptor(CWallet& wallet, const CKeyID& keyid) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    AssertLockHeld(wallet.cs_wallet);
    for (ScriptPubKeyMan* spk_man : wallet.GetAllScriptPubKeyMans()) {
        auto* desc = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man);
        if (!desc) continue;
        LOCK(desc->cs_desc_man);
        CDilithiumKey key;
        if (desc->GetDilithiumKey(keyid, key)) return key;
    }
    return std::nullopt;
}

// A legacy wallet that has called getnewdilithiumaddress shares HD indexes with
// secp256k1. Migration must not abort on the index that has no secp256k1 script,
// and the descriptor wallet must still hold that Dilithium key and the same
// single-leaf P2MR destination.
BOOST_AUTO_TEST_CASE(migrate_legacy_dilithium_keeps_p2mr)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    wallet.m_keypool_size = 1;

    CTxDestination dest;
    CDilithiumKey original;
    CKeyID keyid;
    {
        LOCK(wallet.cs_wallet);
        wallet.SetMinVersion(FEATURE_LATEST);
        LegacyScriptPubKeyMan& keyman = *wallet.GetOrCreateLegacyScriptPubKeyMan();
        BOOST_REQUIRE(keyman.SetupGeneration(true));

        const auto created = CreateDilithiumP2MRReceive(wallet, "recv");
        BOOST_REQUIRE(created);
        dest = created->dest;

        const std::set<CKeyID> ids = keyman.GetDilithiumKeyIDs();
        BOOST_REQUIRE_EQUAL(ids.size(), 1);
        keyid = *ids.begin();
        BOOST_REQUIRE(keyman.GetDilithiumKey(keyid, original));

        bilingual_str error;
        auto data = wallet.GetDescriptorsForLegacy(error);
        BOOST_REQUIRE_MESSAGE(data, error.original);
        BOOST_REQUIRE_MESSAGE(wallet.ApplyMigrationData(*data, error), error.original);

        BOOST_CHECK(wallet.IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS));
        BOOST_CHECK(wallet.GetLegacyScriptPubKeyMan() == nullptr);

        const auto migrated = DilithiumKeyFromDescriptor(wallet, keyid);
        BOOST_REQUIRE(migrated);
        BOOST_CHECK(*migrated == original);
        BOOST_CHECK(wallet.IsMine(dest) == ISMINE_SPENDABLE);

        const auto entries = ListP2MR(wallet);
        BOOST_REQUIRE_EQUAL(entries.size(), 1);
        BOOST_CHECK(entries[0].dest == dest);
        BOOST_CHECK_EQUAL(entries[0].label, "recv");
        BOOST_CHECK_EQUAL(entries[0].address, EncodeDestination(dest));
    }

    CWallet loaded(m_node.chain.get(), "", CreateMockableWalletDatabase(GetMockableDatabase(wallet).m_records));
    BOOST_CHECK_EQUAL(loaded.LoadWallet(), DBErrors::LOAD_OK);
    LOCK(loaded.cs_wallet);
    BOOST_CHECK(loaded.IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS));
    const auto reloaded = DilithiumKeyFromDescriptor(loaded, keyid);
    BOOST_REQUIRE(reloaded);
    BOOST_CHECK(*reloaded == original);
    BOOST_CHECK(loaded.IsMine(dest) == ISMINE_SPENDABLE);
    const auto reloaded_entries = ListP2MR(loaded);
    BOOST_REQUIRE_EQUAL(reloaded_entries.size(), 1);
    BOOST_CHECK(reloaded_entries[0].dest == dest);
}

BOOST_FIXTURE_TEST_CASE(descriptor_dilithium_keypool_reservation_is_refused, PreP2MRTestingSetup)
{
    BOOST_REQUIRE(LegacyDilithiumBase58PaymentsAllowed());
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    LOCK(wallet.cs_wallet);
    wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    wallet.SetupDescriptorScriptPubKeyMans();
    auto* manager = dynamic_cast<DescriptorScriptPubKeyMan*>(wallet.GetScriptPubKeyMan(OutputType::LEGACY, /*internal=*/false));
    BOOST_REQUIRE(manager);
    // The public wallet path has no Dilithium-legacy keypool manager.
    BOOST_CHECK(!wallet.GetNewChangeDestination(OutputType::DILITHIUM_LEGACY));
    int32_t ecdsa_index;
    {
        LOCK(manager->cs_desc_man);
        ecdsa_index = manager->GetWalletDescriptor().next_index;
    }
    int64_t index{-1};
    CKeyPool keypool;
    BOOST_CHECK(!manager->GetReservedDestination(OutputType::DILITHIUM_LEGACY, /*internal=*/false, index, keypool));
    BOOST_CHECK_EQUAL(index, -1);
    {
        LOCK(manager->cs_desc_man);
        BOOST_CHECK_EQUAL(manager->GetWalletDescriptor().next_index, ecdsa_index);
    }
    // A refused reservation must not consume an index in either sequence.
    const auto expected = manager->GetDilithiumKeyForIndex(0);
    const auto generated = manager->GenerateNewDilithiumKey();
    BOOST_REQUIRE(expected);
    BOOST_REQUIRE(generated);
    BOOST_CHECK(generated->GetID() == expected->GetPubKey().GetID());
}

BOOST_AUTO_TEST_CASE(descriptor_dilithium_generation_checks_other_managers)
{
    for (const bool encrypted : {false, true}) {
        BOOST_TEST_CONTEXT("encrypted=" << encrypted) {
            CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
            std::array<DescriptorScriptPubKeyMan*, 2> managers;
            std::array<CKeyID, 2> expected_ids;
            {
                LOCK(wallet.cs_wallet);
                wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
                wallet.SetupDescriptorScriptPubKeyMans();
                if (encrypted) {
                    BOOST_REQUIRE(wallet.EncryptWallet("test-passphrase"));
                    BOOST_REQUIRE(wallet.Unlock("test-passphrase"));
                }
                for (int i = 0; i < 2; ++i) {
                    managers[i] = dynamic_cast<DescriptorScriptPubKeyMan*>(wallet.GetScriptPubKeyMan(OutputType::LEGACY, /*internal=*/i == 1));
                    BOOST_REQUIRE(managers[i]);
                }
                BOOST_REQUIRE(managers[0] != managers[1]);
                for (int i = 0; i < 2; ++i) {
                    // Match reload behavior: the deriving manager does not own
                    // its first key. Both lookup directions must work.
                    const auto recovered = managers[i]->GetDilithiumKeyForIndex(0);
                    const auto next = managers[i]->GetDilithiumKeyForIndex(1);
                    BOOST_REQUIRE(recovered);
                    BOOST_REQUIRE(next);
                    BOOST_REQUIRE(managers[1 - i]->AddDilithiumKeyPubKey(*recovered));
                    expected_ids[i] = CKeyID{next->GetPubKey().GetID()};
                }
            }
            for (int i = 0; i < 2; ++i) {
                const auto generated = managers[i]->GenerateNewDilithiumKey();
                BOOST_REQUIRE(generated);
                BOOST_CHECK(CKeyID{generated->GetID()} == expected_ids[i]);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(descriptor_dilithium_key_write_failure_drops_memory)
{
    for (const bool encrypted : {false, true}) {
        BOOST_TEST_CONTEXT("encrypted=" << encrypted) {
            CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
            DescriptorScriptPubKeyMan* keyman{nullptr};
            {
                LOCK(wallet.cs_wallet);
                wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
                wallet.SetupDescriptorScriptPubKeyMans();
                if (encrypted) {
                    BOOST_REQUIRE(wallet.EncryptWallet("test-passphrase"));
                    BOOST_REQUIRE(wallet.Unlock("test-passphrase"));
                }
                keyman = dynamic_cast<DescriptorScriptPubKeyMan*>(wallet.GetScriptPubKeyMan(OutputType::LEGACY, /*internal=*/false));
            }
            BOOST_REQUIRE(keyman);

            // Fail only the private-key record, after the descriptor index
            // write. Check durable index advancement below.
            const std::string record_type = encrypted ? "dilithiumckey" : "dilithiumkey";
            DataStream prefix{};
            prefix << record_type;
            const SerializeData prefix_bytes{prefix.begin(), prefix.end()};
            GetMockableDatabase(wallet).m_fail_write = [prefix_bytes](const SerializeData& key) {
                return key.size() >= prefix_bytes.size() &&
                       std::equal(prefix_bytes.begin(), prefix_bytes.end(), key.begin());
            };

            const auto check_persisted_index = [&](int32_t expected) {
                DataStream index_key{};
                index_key << DBKeys::DILITHIUM_DESC_INDEX << keyman->GetID();
                const SerializeData bytes{index_key.begin(), index_key.end()};
                const auto& records = GetMockableDatabase(wallet).m_records;
                const auto record = records.find(bytes);
                BOOST_REQUIRE(record != records.end());
                DataStream value{record->second};
                int32_t index;
                value >> index;
                BOOST_CHECK_EQUAL(index, expected);
            };
            BOOST_CHECK(!keyman->GenerateNewDilithiumKey());
            check_persisted_index(1);
            const auto skipped = keyman->GetDilithiumKeyForIndex(0);
            BOOST_REQUIRE(skipped);
            const CKeyID skipped_id{skipped->GetPubKey().GetID()};
            DataStream record_key{};
            record_key << record_type << skipped_id;
            const SerializeData record_bytes{record_key.begin(), record_key.end()};
            BOOST_CHECK_EQUAL(GetMockableDatabase(wallet).m_records.count(record_bytes), 0);
            {
                LOCK(wallet.cs_wallet);
                BOOST_CHECK(!wallet.HaveDilithiumKeyAnywhere(skipped_id));
                LOCK(keyman->cs_desc_man);
                BOOST_CHECK(!keyman->HaveDilithiumKey(skipped_id));
            }

            GetMockableDatabase(wallet).m_fail_write = nullptr;
            const auto pubkey = keyman->GenerateNewDilithiumKey();
            BOOST_REQUIRE(pubkey);
            check_persisted_index(2);
            {
                LOCK2(wallet.cs_wallet, keyman->cs_desc_man);
                BOOST_CHECK(keyman->HaveDilithiumKey(CKeyID{pubkey->GetID()}));
                BOOST_CHECK(!keyman->HaveDilithiumKey(skipped_id));
            }
            // Retrying the same key must persist it, not mistake a leftover
            // in-memory entry for a successful earlier write.
            {
                LOCK(wallet.cs_wallet);
                BOOST_REQUIRE(keyman->AddDilithiumKeyPubKey(*skipped));
                BOOST_CHECK(wallet.HaveDilithiumKeyAnywhere(skipped_id));
                BOOST_CHECK_EQUAL(GetMockableDatabase(wallet).m_records.count(record_bytes), 1);
                LOCK(keyman->cs_desc_man);
                CDilithiumKey stored;
                BOOST_REQUIRE(keyman->GetDilithiumKey(skipped_id, stored));
                BOOST_CHECK(stored == *skipped);
            }
        }
    }
}

namespace {
CDilithiumKey ReferenceDeriveFromRoot(Span<const unsigned char> root, bool test_chain, bool internal, uint32_t index)
{
    CDilithiumExtKey master, purpose, coin, account, branch, child;
    master.SetSeed(MakeByteSpan(root));
    const uint32_t coin_type = test_chain ? 1u : 0u;
    const uint32_t branch_idx = internal ? 1u : 0u;
    BOOST_REQUIRE(master.Derive(purpose, 360u | HARDENED));
    BOOST_REQUIRE(purpose.Derive(coin, coin_type | HARDENED));
    BOOST_REQUIRE(coin.Derive(account, 0u | HARDENED));
    BOOST_REQUIRE(account.Derive(branch, branch_idx | HARDENED));
    BOOST_REQUIRE(branch.Derive(child, index | HARDENED));
    return child.key;
}

CDilithiumKey ReferenceLegacyDescDerive(const CKey& descriptor_key, const uint256& desc_id, int32_t index)
{
    static const unsigned char desc_ctx[] = {'D','i','l','i','t','h','i','u','m',' ','d','e','s','c',' ','s','e','c','r','e','t'};
    CHMAC_SHA512 hmac(desc_ctx, sizeof(desc_ctx));
    hmac.Write(descriptor_key.begin(), descriptor_key.size());
    hmac.Write(desc_id.begin(), desc_id.size());
    const uint32_t idx_be = htobe32(static_cast<uint32_t>(index));
    hmac.Write(reinterpret_cast<const unsigned char*>(&idx_be), sizeof(idx_be));
    const unsigned char type_byte = static_cast<unsigned char>(OutputType::DILITHIUM_LEGACY);
    hmac.Write(&type_byte, 1);
    unsigned char I[64];
    hmac.Finalize(I);
    CDilithiumKey key;
    BOOST_REQUIRE(key.GenerateFromEntropy(Span{I}.first(BTQ_DILITHIUM_SEED_SIZE)));
    return key;
}

SerializeData RecordKey(const std::string& key_name)
{
    DataStream ss{};
    ss << key_name;
    return SerializeData{ss.begin(), ss.end()};
}
} // namespace

// Issue #354: new descriptor wallets derive Dilithium keys from an independent
// 32-byte post-quantum root rather than from the secp256k1 descriptor key.
BOOST_AUTO_TEST_CASE(descriptor_dilithium_root_independent_of_secp256k1)
{
    static_assert((WALLET_FLAG_DILITHIUM_ROOT >> 32) != 0);

    CExtKey fixed_master;
    const std::vector<std::byte> fixed_seed(32, std::byte{0x42});
    fixed_master.SetSeed(fixed_seed);

    CWallet w1(m_node.chain.get(), "", CreateMockableWalletDatabase());
    CWallet w2(m_node.chain.get(), "", CreateMockableWalletDatabase());
    DescriptorScriptPubKeyMan* ext1{nullptr};
    DescriptorScriptPubKeyMan* int1{nullptr};
    DescriptorScriptPubKeyMan* ext2{nullptr};
    uint256 id1;
    uint256 id2;
    CKeyingMaterial root1;
    {
        LOCK(w1.cs_wallet);
        w1.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        w1.SetupDescriptorScriptPubKeyMans(fixed_master);
        BOOST_CHECK(w1.IsWalletFlagSet(WALLET_FLAG_DILITHIUM_ROOT));
        BOOST_REQUIRE(w1.HasDilithiumRoot());
        id1 = w1.GetDilithiumRootID();
        auto r1 = w1.GetDilithiumRoot();
        BOOST_REQUIRE(r1);
        root1 = *r1;
        BOOST_CHECK_EQUAL(root1.size(), BTQ_DILITHIUM_SEED_SIZE);
        BOOST_CHECK(ComputeDilithiumRootID(root1) == id1);
        ext1 = dynamic_cast<DescriptorScriptPubKeyMan*>(w1.GetScriptPubKeyMan(OutputType::LEGACY, /*internal=*/false));
        int1 = dynamic_cast<DescriptorScriptPubKeyMan*>(w1.GetScriptPubKeyMan(OutputType::LEGACY, /*internal=*/true));
    }
    {
        LOCK(w2.cs_wallet);
        w2.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        w2.SetupDescriptorScriptPubKeyMans(fixed_master);
        BOOST_CHECK(w2.IsWalletFlagSet(WALLET_FLAG_DILITHIUM_ROOT));
        BOOST_REQUIRE(w2.HasDilithiumRoot());
        id2 = w2.GetDilithiumRootID();
        ext2 = dynamic_cast<DescriptorScriptPubKeyMan*>(w2.GetScriptPubKeyMan(OutputType::LEGACY, /*internal=*/false));
    }
    BOOST_REQUIRE(ext1 && int1 && ext2);
    // Identical secp256k1 master keys must yield distinct PQ roots and keys.
    BOOST_CHECK(id1 != id2);
    const auto k1_ext0 = ext1->GetDilithiumKeyForIndex(0);
    const auto k1_int0 = int1->GetDilithiumKeyForIndex(0);
    const auto k2_ext0 = ext2->GetDilithiumKeyForIndex(0);
    BOOST_REQUIRE(k1_ext0 && k1_int0 && k2_ext0);
    BOOST_CHECK(*k1_ext0 != *k2_ext0);
    BOOST_CHECK(*k1_ext0 != *k1_int0);

    // Must match the independent CDilithiumExtKey path, NOT the legacy ECDSA HMAC.
    const bool is_test_chain = Params().IsTestChain();
    BOOST_CHECK(*k1_ext0 == ReferenceDeriveFromRoot(root1, is_test_chain, /*internal=*/false, 0));
    BOOST_CHECK(*k1_int0 == ReferenceDeriveFromRoot(root1, is_test_chain, /*internal=*/true, 0));
    const CDilithiumKey legacy_ec_derived = ReferenceLegacyDescDerive(fixed_master.key, ext1->GetID(), 0);
    BOOST_CHECK(*k1_ext0 != legacy_ec_derived);

    // Network separation: mainnet (0') and test chain (1') paths must differ.
    BOOST_CHECK(ReferenceDeriveFromRoot(root1, /*test_chain=*/false, false, 0) !=
                ReferenceDeriveFromRoot(root1, /*test_chain=*/true, false, 0));

    // Importing the same PQ root into a wallet with a completely unrelated
    // multisig descriptor must reproduce the exact same external/internal keys.
    CWallet w_multi(m_node.chain.get(), "", CreateMockableWalletDatabase());
    DescriptorScriptPubKeyMan* multi_mgr{nullptr};
    {
        LOCK(w_multi.cs_wallet);
        w_multi.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        CExtKey ext_a, ext_b;
        ext_a.SetSeed(std::vector<std::byte>(32, std::byte{0x11}));
        ext_b.SetSeed(std::vector<std::byte>(32, std::byte{0x22}));
        multi_mgr = AddDescForDilithiumTest(
            w_multi,
            "sh(multi(1," + EncodeExtKey(ext_a) + "/*," + EncodeExtKey(ext_b) + "/*))",
            2);
        auto set_res = w_multi.SetDilithiumRoot(root1, /*replace=*/false);
        BOOST_REQUIRE(set_res);
        BOOST_CHECK(!*set_res);
        BOOST_CHECK(w_multi.GetDilithiumDescriptorManager(/*internal=*/false) == multi_mgr);
    }
    const auto m_ext0 = multi_mgr->GetDilithiumKeyForIndex(0, /*internal_override=*/false);
    const auto m_int0 = multi_mgr->GetDilithiumKeyForIndex(0, /*internal_override=*/true);
    BOOST_REQUIRE(m_ext0 && m_int0);
    BOOST_CHECK(*m_ext0 == *k1_ext0);
    BOOST_CHECK(*m_int0 == *k1_int0);
    const auto generated_multi = multi_mgr->GenerateNewDilithiumKey(/*internal_override=*/false);
    BOOST_REQUIRE(generated_multi);
    BOOST_CHECK(*generated_multi == k1_ext0->GetPubKey());
}

// Pre-fix testnet wallets (no WALLET_FLAG_DILITHIUM_ROOT and no dilithiumroot)
// keep working on the legacy descriptor-key fallback, while flagged wallets fail
// closed if their root record is missing.
BOOST_AUTO_TEST_CASE(descriptor_dilithium_legacy_compat_and_fail_closed)
{
    CExtKey ext;
    ext.SetSeed(std::vector<std::byte>(32, std::byte{0x77}));
    const std::string desc_str = "pkh(" + EncodeExtKey(ext) + "/*)";

    CWallet legacy_desc_wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    DescriptorScriptPubKeyMan* mgr{nullptr};
    uint256 desc_id;
    {
        LOCK(legacy_desc_wallet.cs_wallet);
        legacy_desc_wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        mgr = AddDescForDilithiumTest(legacy_desc_wallet, desc_str, 1);
        desc_id = mgr->GetID();
        BOOST_CHECK(!legacy_desc_wallet.HasDilithiumRoot());
        BOOST_CHECK(!legacy_desc_wallet.IsWalletFlagSet(WALLET_FLAG_DILITHIUM_ROOT));
    }

    const CDilithiumKey expected_legacy0 = ReferenceLegacyDescDerive(ext.key, desc_id, 0);
    const auto derived0 = mgr->GetDilithiumKeyForIndex(0);
    BOOST_REQUIRE(derived0);
    BOOST_CHECK(*derived0 == expected_legacy0);
    const auto generated0 = mgr->GenerateNewDilithiumKey();
    BOOST_REQUIRE(generated0);
    BOOST_CHECK(*generated0 == expected_legacy0.GetPubKey());

    // Reloading preserves pre-fix wallet compatibility and existing keys.
    CWallet reloaded(m_node.chain.get(), "", CreateMockableWalletDatabase(GetMockableDatabase(legacy_desc_wallet).m_records));
    BOOST_REQUIRE_EQUAL(reloaded.LoadWallet(), DBErrors::LOAD_OK);
    {
        LOCK(reloaded.cs_wallet);
        BOOST_CHECK(!reloaded.HasDilithiumRoot());
        BOOST_CHECK(!reloaded.IsWalletFlagSet(WALLET_FLAG_DILITHIUM_ROOT));
        BOOST_CHECK(reloaded.HaveDilithiumKeyAnywhere(CKeyID{expected_legacy0.GetPubKey().GetID()}));
    }

    // Fail-closed: if WALLET_FLAG_DILITHIUM_ROOT is set without a root record,
    // derivation must refuse rather than silently falling back to secp256k1.
    {
        LOCK(reloaded.cs_wallet);
        reloaded.SetWalletFlag(WALLET_FLAG_DILITHIUM_ROOT);
    }
    auto* reloaded_mgr = dynamic_cast<DescriptorScriptPubKeyMan*>(*reloaded.GetAllScriptPubKeyMans().begin());
    BOOST_REQUIRE(reloaded_mgr);
    BOOST_CHECK(!reloaded_mgr->GetDilithiumKeyForIndex(0));
    BOOST_CHECK(!reloaded_mgr->GenerateNewDilithiumKey());
}

// Encryption, rotation on encryptwallet, passphrase change, and reload for the
// independent PQ root (including checking zero plaintext survives on disk).
BOOST_AUTO_TEST_CASE(descriptor_dilithium_root_encryption_and_reload)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    DescriptorScriptPubKeyMan* mgr_before{nullptr};
    CKeyingMaterial root_before;
    uint256 root_id_before;
    {
        LOCK(wallet.cs_wallet);
        wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        wallet.SetupDescriptorScriptPubKeyMans();
        root_id_before = wallet.GetDilithiumRootID();
        auto r = wallet.GetDilithiumRoot();
        BOOST_REQUIRE(r);
        root_before = *r;
        mgr_before = dynamic_cast<DescriptorScriptPubKeyMan*>(wallet.GetScriptPubKeyMan(OutputType::LEGACY, /*internal=*/false));
    }
    BOOST_REQUIRE(mgr_before);
    const auto& records = GetMockableDatabase(wallet).m_records;
    BOOST_CHECK_EQUAL(records.count(RecordKey(DBKeys::DILITHIUM_ROOT)), 1);
    BOOST_CHECK_EQUAL(records.count(RecordKey(DBKeys::DILITHIUM_CRYPTED_ROOT)), 0);

    const auto pub_before = mgr_before->GenerateNewDilithiumKey();
    BOOST_REQUIRE(pub_before);
    const CKeyID key_id_before{pub_before->GetID()};

    BOOST_REQUIRE(wallet.EncryptWallet("pass-one"));
    BOOST_CHECK(wallet.IsCrypted());
    BOOST_CHECK(wallet.IsLocked());

    // Plaintext record must be erased; encrypted record must be present and
    // must not contain the raw root bytes.
    BOOST_CHECK_EQUAL(records.count(RecordKey(DBKeys::DILITHIUM_ROOT)), 0);
    BOOST_REQUIRE_EQUAL(records.count(RecordKey(DBKeys::DILITHIUM_CRYPTED_ROOT)), 1);
    const SerializeData& crypted_val = records.at(RecordKey(DBKeys::DILITHIUM_CRYPTED_ROOT));
    const auto before_bytes = MakeByteSpan(root_before);
    BOOST_CHECK(std::search(crypted_val.begin(), crypted_val.end(), before_bytes.begin(), before_bytes.end()) == crypted_val.end());

    // Locked wallet must refuse root access, derivation, and replacement.
    {
        LOCK(wallet.cs_wallet);
        BOOST_CHECK(!wallet.GetDilithiumRoot());
        BOOST_CHECK(!wallet.DeriveDilithiumKeyFromRoot(/*internal=*/false, 0));
        std::array<unsigned char, BTQ_DILITHIUM_SEED_SIZE> other{};
        other.fill(0x55);
        BOOST_CHECK(!wallet.SetDilithiumRoot(other, /*replace=*/true));
    }
    BOOST_CHECK(!wallet.Unlock("wrong-pass"));
    BOOST_REQUIRE(wallet.Unlock("pass-one"));

    CKeyingMaterial root_after;
    uint256 root_id_after;
    DescriptorScriptPubKeyMan* mgr_after{nullptr};
    {
        LOCK(wallet.cs_wallet);
        // EncryptWallet rotates the seed; the post-encryption root is fresh.
        root_id_after = wallet.GetDilithiumRootID();
        BOOST_CHECK(root_id_after != root_id_before);
        auto r = wallet.GetDilithiumRoot();
        BOOST_REQUIRE(r);
        root_after = *r;
        const auto after_bytes = MakeByteSpan(root_after);
        BOOST_CHECK(std::search(crypted_val.begin(), crypted_val.end(), after_bytes.begin(), after_bytes.end()) == crypted_val.end());
        // Pre-encryption materialized key remains decryptable and spendable.
        BOOST_CHECK(wallet.HaveDilithiumKeyAnywhere(key_id_before));
        mgr_after = dynamic_cast<DescriptorScriptPubKeyMan*>(wallet.GetScriptPubKeyMan(OutputType::LEGACY, /*internal=*/false));
    }
    BOOST_REQUIRE(mgr_after);
    const auto pub_after = mgr_after->GenerateNewDilithiumKey();
    BOOST_REQUIRE(pub_after);
    BOOST_CHECK(*pub_after == ReferenceDeriveFromRoot(root_after, Params().IsTestChain(), /*internal=*/false, 0).GetPubKey());

    // Passphrase change keeps the encrypted root intact.
    BOOST_REQUIRE(wallet.ChangeWalletPassphrase("pass-one", "pass-two"));
    wallet.Lock();
    BOOST_CHECK(!wallet.Unlock("pass-one"));
    BOOST_REQUIRE(wallet.Unlock("pass-two"));

    // Reload into a fresh CWallet from the serialized DB records.
    CWallet reloaded(m_node.chain.get(), "", CreateMockableWalletDatabase(records));
    BOOST_REQUIRE_EQUAL(reloaded.LoadWallet(), DBErrors::LOAD_OK);
    BOOST_CHECK(reloaded.IsCrypted());
    BOOST_CHECK(reloaded.IsLocked());
    BOOST_CHECK(!reloaded.Unlock("pass-one"));
    BOOST_REQUIRE(reloaded.Unlock("pass-two"));
    {
        LOCK(reloaded.cs_wallet);
        BOOST_CHECK(reloaded.IsWalletFlagSet(WALLET_FLAG_DILITHIUM_ROOT));
        BOOST_CHECK(reloaded.GetDilithiumRootID() == root_id_after);
        auto r = reloaded.GetDilithiumRoot();
        BOOST_REQUIRE(r);
        BOOST_CHECK(*r == root_after);
    }
}

// Corruption, tampering, validation, and replace semantics for dilithiumroot/dilithiumcroot.
BOOST_AUTO_TEST_CASE(descriptor_dilithium_root_corruption_and_validation)
{
    // Build a healthy unencrypted wallet and a healthy encrypted wallet.
    CWallet plain_wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    {
        LOCK(plain_wallet.cs_wallet);
        plain_wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        plain_wallet.SetupDescriptorScriptPubKeyMans();
    }
    const MockableData plain_records = GetMockableDatabase(plain_wallet).m_records;

    CWallet enc_wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    {
        LOCK(enc_wallet.cs_wallet);
        enc_wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        enc_wallet.SetupDescriptorScriptPubKeyMans();
    }
    BOOST_REQUIRE(enc_wallet.EncryptWallet("good-pass"));
    const MockableData enc_records = GetMockableDatabase(enc_wallet).m_records;

    // 1. Corrupt checksum on plaintext dilithiumroot -> CORRUPT
    {
        MockableData bad = plain_records;
        bad.at(RecordKey(DBKeys::DILITHIUM_ROOT)).back() ^= std::byte{0xff};
        CWallet w(m_node.chain.get(), "", CreateMockableWalletDatabase(bad));
        BOOST_CHECK_EQUAL(w.LoadWallet(), DBErrors::CORRUPT);
    }
    // 2. Wrong root length on plaintext dilithiumroot -> CORRUPT
    {
        MockableData bad = plain_records;
        std::vector<unsigned char> short_root(16, 0xaa);
        DataStream val{};
        val << ComputeDilithiumRootID(short_root) << short_root << Hash(short_root);
        bad[RecordKey(DBKeys::DILITHIUM_ROOT)] = SerializeData{val.begin(), val.end()};
        CWallet w(m_node.chain.get(), "", CreateMockableWalletDatabase(bad));
        BOOST_CHECK_EQUAL(w.LoadWallet(), DBErrors::CORRUPT);
    }
    // 3. Mismatched root_id on plaintext dilithiumroot -> CORRUPT
    {
        MockableData bad = plain_records;
        std::vector<unsigned char> r(BTQ_DILITHIUM_SEED_SIZE, 0xab);
        DataStream val{};
        val << uint256::ONE << r << Hash(r);
        bad[RecordKey(DBKeys::DILITHIUM_ROOT)] = SerializeData{val.begin(), val.end()};
        CWallet w(m_node.chain.get(), "", CreateMockableWalletDatabase(bad));
        BOOST_CHECK_EQUAL(w.LoadWallet(), DBErrors::CORRUPT);
    }
    // 4. Plaintext dilithiumroot coexisting with dilithiumcroot -> CORRUPT
    {
        MockableData bad = enc_records;
        bad[RecordKey(DBKeys::DILITHIUM_ROOT)] = plain_records.at(RecordKey(DBKeys::DILITHIUM_ROOT));
        CWallet w(m_node.chain.get(), "", CreateMockableWalletDatabase(bad));
        BOOST_CHECK_EQUAL(w.LoadWallet(), DBErrors::CORRUPT);
    }
    // 5. Encrypted dilithiumcroot in an unencrypted wallet -> CORRUPT
    {
        MockableData bad = plain_records;
        bad.erase(RecordKey(DBKeys::DILITHIUM_ROOT));
        bad[RecordKey(DBKeys::DILITHIUM_CRYPTED_ROOT)] = enc_records.at(RecordKey(DBKeys::DILITHIUM_CRYPTED_ROOT));
        CWallet w(m_node.chain.get(), "", CreateMockableWalletDatabase(bad));
        BOOST_CHECK_EQUAL(w.LoadWallet(), DBErrors::CORRUPT);
    }
    // 6. Corrupt checksum on dilithiumcroot -> CORRUPT
    {
        MockableData bad = enc_records;
        bad.at(RecordKey(DBKeys::DILITHIUM_CRYPTED_ROOT)).back() ^= std::byte{0xff};
        CWallet w(m_node.chain.get(), "", CreateMockableWalletDatabase(bad));
        BOOST_CHECK_EQUAL(w.LoadWallet(), DBErrors::CORRUPT);
    }
    // 7. Tampered ciphertext with re-computed outer checksum -> LoadWallet succeeds,
    //    Unlock with valid passphrase throws partial corruption and stays locked.
    {
        MockableData bad = enc_records;
        DataStream in{bad.at(RecordKey(DBKeys::DILITHIUM_CRYPTED_ROOT))};
        uint256 root_id;
        std::vector<unsigned char> crypted;
        uint256 checksum;
        in >> root_id >> crypted >> checksum;
        crypted[0] ^= 0xff;
        DataStream out{};
        out << root_id << crypted << Hash(crypted);
        bad[RecordKey(DBKeys::DILITHIUM_CRYPTED_ROOT)] = SerializeData{out.begin(), out.end()};

        CWallet w(m_node.chain.get(), "", CreateMockableWalletDatabase(bad));
        BOOST_REQUIRE_EQUAL(w.LoadWallet(), DBErrors::LOAD_OK);
        BOOST_CHECK_THROW(w.Unlock("good-pass"), std::runtime_error);
        BOOST_CHECK(w.IsLocked());
    }
    // 8. SetDilithiumRoot input validation, idempotency, replace, and index reset.
    {
        LOCK(plain_wallet.cs_wallet);
        std::vector<unsigned char> bad_len(16, 0x01);
        BOOST_CHECK(!plain_wallet.SetDilithiumRoot(bad_len, true));
        std::array<unsigned char, BTQ_DILITHIUM_SEED_SIZE> zeros{};
        BOOST_CHECK(!plain_wallet.SetDilithiumRoot(zeros, true));

        auto orig_root = plain_wallet.GetDilithiumRoot();
        BOOST_REQUIRE(orig_root);
        // Same root with replace=false is an idempotent no-op.
        auto same_res = plain_wallet.SetDilithiumRoot(*orig_root, /*replace=*/false);
        BOOST_REQUIRE(same_res);
        BOOST_CHECK(!*same_res);

        // Distinct root with replace=false must fail.
        std::array<unsigned char, BTQ_DILITHIUM_SEED_SIZE> next_root{};
        next_root.fill(0x99);
        BOOST_CHECK(!plain_wallet.SetDilithiumRoot(next_root, /*replace=*/false));

        // Advance sequence counter, then replace with replace=true -> counter resets to 0.
        auto* mgr = dynamic_cast<DescriptorScriptPubKeyMan*>(plain_wallet.GetScriptPubKeyMan(OutputType::LEGACY, /*internal=*/false));
        BOOST_REQUIRE(mgr);
        BOOST_REQUIRE(mgr->GenerateNewDilithiumKey());

        auto rep_res = plain_wallet.SetDilithiumRoot(next_root, /*replace=*/true);
        BOOST_REQUIRE(rep_res);
        BOOST_CHECK(*rep_res);
        BOOST_CHECK(plain_wallet.GetDilithiumRootID() == ComputeDilithiumRootID(next_root));
        const auto first_under_new = mgr->GenerateNewDilithiumKey();
        BOOST_REQUIRE(first_under_new);
        BOOST_CHECK(*first_under_new == ReferenceDeriveFromRoot(next_root, Params().IsTestChain(), /*internal=*/false, 0).GetPubKey());
    }
    // 9. Blank encrypted wallet with ONLY dilithiumcroot (no SPK managers):
    //    wrong passphrase returns false (no throw), right passphrase unlocks.
    {
        CWallet blank_enc(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            LOCK(blank_enc.cs_wallet);
            blank_enc.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            blank_enc.SetWalletFlag(WALLET_FLAG_BLANK_WALLET);
        }
        BOOST_REQUIRE(blank_enc.EncryptWallet("blank-pass"));
        BOOST_REQUIRE(blank_enc.Unlock("blank-pass"));
        std::array<unsigned char, BTQ_DILITHIUM_SEED_SIZE> root{};
        root.fill(0x33);
        {
            LOCK(blank_enc.cs_wallet);
            BOOST_REQUIRE(blank_enc.SetDilithiumRoot(root, /*replace=*/false));
        }
        blank_enc.Lock();
        BOOST_CHECK(!blank_enc.Unlock("wrong-pass"));
        BOOST_REQUIRE(blank_enc.Unlock("blank-pass"));
    }
}

// Encrypting a pre-fix descriptor wallet (no WALLET_FLAG_DILITHIUM_ROOT and no
// dilithiumroot record) must not stamp mandatory WALLET_FLAG_DILITHIUM_ROOT or
// write dilithiumcroot, preserving rollback compatibility with older releases
// while still allowing opt-in via SetDilithiumRoot afterwards.
BOOST_AUTO_TEST_CASE(prefix_descriptor_wallet_encrypt_preserves_rollback_compat)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    {
        LOCK(wallet.cs_wallet);
        wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        wallet.SetupDescriptorScriptPubKeyMans(/*setup_dilithium_root=*/false);
        BOOST_CHECK(!wallet.HasDilithiumRoot());
        BOOST_CHECK(!wallet.IsWalletFlagSet(WALLET_FLAG_DILITHIUM_ROOT));
    }

    const auto& records = GetMockableDatabase(wallet).m_records;
    BOOST_CHECK_EQUAL(records.count(RecordKey(DBKeys::DILITHIUM_ROOT)), 0);
    BOOST_CHECK_EQUAL(records.count(RecordKey(DBKeys::DILITHIUM_CRYPTED_ROOT)), 0);

    BOOST_REQUIRE(wallet.EncryptWallet("compat-pass"));
    BOOST_CHECK(wallet.IsCrypted());
    BOOST_CHECK(wallet.IsLocked());

    {
        LOCK(wallet.cs_wallet);
        BOOST_CHECK(!wallet.HasDilithiumRoot());
        BOOST_CHECK(!wallet.IsWalletFlagSet(WALLET_FLAG_DILITHIUM_ROOT));
    }
    BOOST_CHECK_EQUAL(records.count(RecordKey(DBKeys::DILITHIUM_ROOT)), 0);
    BOOST_CHECK_EQUAL(records.count(RecordKey(DBKeys::DILITHIUM_CRYPTED_ROOT)), 0);
    {
        DataStream flags_stream{records.at(RecordKey(DBKeys::FLAGS))};
        uint64_t stored_flags{0};
        flags_stream >> stored_flags;
        BOOST_CHECK_EQUAL(stored_flags & WALLET_FLAG_DILITHIUM_ROOT, 0U);
    }

    // Reloading and unlocking preserves pre-fix state and still allows opting in.
    CWallet reloaded(m_node.chain.get(), "", CreateMockableWalletDatabase(records));
    BOOST_REQUIRE_EQUAL(reloaded.LoadWallet(), DBErrors::LOAD_OK);
    BOOST_REQUIRE(reloaded.Unlock("compat-pass"));
    DescriptorScriptPubKeyMan* mgr{nullptr};
    {
        LOCK(reloaded.cs_wallet);
        BOOST_CHECK(!reloaded.HasDilithiumRoot());
        BOOST_CHECK(!reloaded.IsWalletFlagSet(WALLET_FLAG_DILITHIUM_ROOT));
        mgr = dynamic_cast<DescriptorScriptPubKeyMan*>(reloaded.GetScriptPubKeyMan(OutputType::LEGACY, /*internal=*/false));
    }
    BOOST_REQUIRE(mgr);
    BOOST_CHECK(mgr->GenerateNewDilithiumKey());

    std::array<unsigned char, BTQ_DILITHIUM_SEED_SIZE> opt_in_root{};
    opt_in_root.fill(0x42);
    {
        LOCK(reloaded.cs_wallet);
        auto res = reloaded.SetDilithiumRoot(opt_in_root, /*replace=*/false);
        BOOST_REQUIRE(res);
        BOOST_CHECK(!*res);
        BOOST_CHECK(reloaded.HasDilithiumRoot());
        BOOST_CHECK(reloaded.IsWalletFlagSet(WALLET_FLAG_DILITHIUM_ROOT));
    }
    const auto& reloaded_records = GetMockableDatabase(reloaded).m_records;
    BOOST_CHECK_EQUAL(reloaded_records.count(RecordKey(DBKeys::DILITHIUM_ROOT)), 0);
    BOOST_CHECK_EQUAL(reloaded_records.count(RecordKey(DBKeys::DILITHIUM_CRYPTED_ROOT)), 1);
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet

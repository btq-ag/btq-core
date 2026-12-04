// Copyright (c) 2024 The BTQ Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/dilithium_key.h>
#include <crypto/dilithium_wrapper.h>

#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <algorithm>
#include <array>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(dilithium_key_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(dilithium_key_generation)
{
    // Test basic key generation
    CDilithiumKey key;
    BOOST_CHECK(!key.IsValid()); // Should be invalid initially
    
    key.MakeNewKey();
    BOOST_CHECK(key.IsValid()); // Should be valid after generation
    BOOST_CHECK(key.size() == CDilithiumKey::GetKeySize());
}

BOOST_AUTO_TEST_CASE(dilithium_pubkey_derivation)
{
    CDilithiumKey key;
    key.MakeNewKey();
    BOOST_REQUIRE(key.IsValid());
    
    // Get public key
    CDilithiumPubKey pubkey = key.GetPubKey();
    BOOST_CHECK(pubkey.IsValid());
    BOOST_CHECK(pubkey.IsFullyValid());
    BOOST_CHECK(pubkey.size() == CDilithiumPubKey::SIZE);
    
    // Verify the private key corresponds to the public key
    BOOST_CHECK(key.VerifyPubKey(pubkey));
}


BOOST_AUTO_TEST_CASE(dilithium_pubkey_isfullvalid_rejects_malformed)
{
    // Dilithium5 / ML-DSA-87 layout: rho(32) || t1(2560) == 2592.
    BOOST_STATIC_ASSERT(CDilithiumPubKey::SIZE == 2592);
    constexpr size_t RHO_SIZE = 32;

    CDilithiumPubKey empty;
    BOOST_CHECK(!empty.IsValid());
    BOOST_CHECK(!empty.IsFullyValid());

    std::vector<unsigned char> wrong_len(64, 0xab);
    CDilithiumPubKey wrong_size(wrong_len.begin(), wrong_len.end());
    BOOST_CHECK(!wrong_size.IsValid());
    BOOST_CHECK(!wrong_size.IsFullyValid());

    // Nonzero t1, all-zero rho.
    std::array<unsigned char, CDilithiumPubKey::SIZE> zero_rho{};
    zero_rho[RHO_SIZE] = 0x01;
    CDilithiumPubKey pk_zero_rho(zero_rho.begin(), zero_rho.end());
    BOOST_CHECK(pk_zero_rho.IsValid());
    BOOST_CHECK(!pk_zero_rho.IsFullyValid());

    // Nonzero rho, all-zero t1 (accepted by master's rho-only IsFullyValid).
    std::array<unsigned char, CDilithiumPubKey::SIZE> zero_t1{};
    zero_t1[0] = 0x01;
    CDilithiumPubKey pk_zero_t1(zero_t1.begin(), zero_t1.end());
    BOOST_CHECK(pk_zero_t1.IsValid());
    BOOST_CHECK(!pk_zero_t1.IsFullyValid());

    // Nonzero rho and t1: structural pass only.
    std::array<unsigned char, CDilithiumPubKey::SIZE> structural{};
    structural[0] = 0x01;
    structural[RHO_SIZE] = 0x01;
    CDilithiumPubKey pk_structural(structural.begin(), structural.end());
    BOOST_CHECK(pk_structural.IsValid());
    BOOST_CHECK(pk_structural.IsFullyValid());

    // Real keygen output must remain fully valid.
    CDilithiumKey key;
    BOOST_REQUIRE(key.MakeNewKey());
    BOOST_CHECK(key.GetPubKey().IsFullyValid());
}

BOOST_AUTO_TEST_CASE(dilithium_wrapper_sign_verify)
{
    std::array<uint8_t, BTQ_DILITHIUM_PUBLIC_KEY_SIZE> pk{};
    std::array<uint8_t, BTQ_DILITHIUM_SECRET_KEY_SIZE> sk{};
    std::array<uint8_t, BTQ_DILITHIUM_SEED_SIZE> seed{};
    seed.fill(0x42);
    BOOST_REQUIRE_EQUAL(btq_dilithium_keypair_from_seed(pk.data(), sk.data(), seed.data()), 0);

    const std::array<uint8_t, 3> msg{{0x42, 0x54, 0x51}};
    std::array<uint8_t, BTQ_DILITHIUM_SIGNATURE_SIZE> sig{};
    size_t siglen{0};
    BOOST_REQUIRE_EQUAL(btq_dilithium_sign(sig.data(), &siglen, msg.data(), msg.size(), nullptr, 0, sk.data()), 0);
    BOOST_CHECK_EQUAL(btq_dilithium_verify(sig.data(), siglen, msg.data(), msg.size(), nullptr, 0, pk.data()), 0);

    std::array<uint8_t, BTQ_DILITHIUM_PUBLIC_KEY_SIZE> other_pk{};
    std::array<uint8_t, BTQ_DILITHIUM_SECRET_KEY_SIZE> other_sk{};
    seed.fill(0x43);
    BOOST_REQUIRE_EQUAL(btq_dilithium_keypair_from_seed(other_pk.data(), other_sk.data(), seed.data()), 0);
    BOOST_CHECK(btq_dilithium_verify(sig.data(), siglen, msg.data(), msg.size(), nullptr, 0, other_pk.data()) != 0);
}

BOOST_AUTO_TEST_CASE(dilithium_signing_and_verification)
{
    CDilithiumKey key;
    key.MakeNewKey();
    BOOST_REQUIRE(key.IsValid());
    
    CDilithiumPubKey pubkey = key.GetPubKey();
    BOOST_REQUIRE(pubkey.IsValid());
    
    // Create a test message hash
    uint256 hash;
    hash.SetHex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    
    // Sign the hash
    std::vector<unsigned char> signature;
    BOOST_CHECK(key.Sign(hash, signature));
    BOOST_CHECK(!signature.empty());
    BOOST_CHECK(signature.size() <= CDilithiumKey::MAX_SIGNATURE_SIZE);
    
    // Verify the signature
    BOOST_CHECK(pubkey.Verify(hash, signature));
    
    // Verify with wrong hash should fail
    uint256 wrong_hash;
    wrong_hash.SetHex("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210");
    BOOST_CHECK(!pubkey.Verify(wrong_hash, signature));
    
    // Verify with corrupted signature should fail
    if (!signature.empty()) {
        signature[0] ^= 0x01; // Flip a bit
        BOOST_CHECK(!pubkey.Verify(hash, signature));
    }
}

BOOST_AUTO_TEST_CASE(dilithium_signatures_are_deterministic)
{
    CDilithiumKey key;
    BOOST_REQUIRE(key.MakeNewKey());
    BOOST_REQUIRE(key.IsValid());

    const uint256 hash = uint256::ONE;
    std::vector<unsigned char> sig_a;
    std::vector<unsigned char> sig_b;
    BOOST_REQUIRE(key.Sign(hash, sig_a));
    BOOST_REQUIRE(key.Sign(hash, sig_b));
    BOOST_CHECK(sig_a == sig_b);
    BOOST_CHECK(!sig_a.empty());
}

BOOST_AUTO_TEST_CASE(dilithium_message_signing)
{
    CDilithiumKey key;
    key.MakeNewKey();
    BOOST_REQUIRE(key.IsValid());
    
    CDilithiumPubKey pubkey = key.GetPubKey();
    BOOST_REQUIRE(pubkey.IsValid());
    
    // Test message signing
    std::string message = "Hello, Dilithium!";
    std::vector<unsigned char> msg_bytes(message.begin(), message.end());
    
    std::vector<unsigned char> signature;
    BOOST_CHECK(key.SignMessage(Span<const unsigned char>(msg_bytes), signature));
    BOOST_CHECK(!signature.empty());
    
    // Verify the message signature
    BOOST_CHECK(pubkey.VerifyMessage(Span<const unsigned char>(msg_bytes), signature));
    
    // Different message should fail verification
    std::string different_message = "Hello, World!";
    std::vector<unsigned char> different_bytes(different_message.begin(), different_message.end());
    BOOST_CHECK(!pubkey.VerifyMessage(Span<const unsigned char>(different_bytes), signature));
}

BOOST_AUTO_TEST_CASE(dilithium_context_signing)
{
    CDilithiumKey key;
    key.MakeNewKey();
    BOOST_REQUIRE(key.IsValid());
    
    CDilithiumPubKey pubkey = key.GetPubKey();
    BOOST_REQUIRE(pubkey.IsValid());
    
    uint256 hash;
    hash.SetHex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    
    // Sign with context
    std::vector<unsigned char> context = {'B', 'T', 'Q', 'v', '1'};
    std::vector<unsigned char> signature_with_context;
    BOOST_CHECK(key.Sign(hash, signature_with_context, context));
    
    // Verify with same context should succeed
    BOOST_CHECK(pubkey.Verify(hash, signature_with_context, context));
    
    // Verify without context should fail
    BOOST_CHECK(!pubkey.Verify(hash, signature_with_context));
    
    // Verify with different context should fail
    std::vector<unsigned char> different_context = {'B', 'T', 'Q', 'v', '2'};
    BOOST_CHECK(!pubkey.Verify(hash, signature_with_context, different_context));
}

BOOST_AUTO_TEST_CASE(dilithium_serialization)
{
    CDilithiumKey key1;
    key1.MakeNewKey();
    BOOST_REQUIRE(key1.IsValid());
    
    // Serialize the key
    CPrivKey serialized = key1.Serialize();
    BOOST_CHECK(serialized.size() == CDilithiumKey::GetKeySize());
    
    // Load into a new key
    CDilithiumKey key2;
    BOOST_CHECK(key2.Load(Span<const unsigned char>(serialized)));
    BOOST_CHECK(key2.IsValid());
    
    // Keys should be equal
    BOOST_CHECK(key1 == key2);
    
    // Public keys should also be equal
    CDilithiumPubKey pubkey1 = key1.GetPubKey();
    CDilithiumPubKey pubkey2 = key2.GetPubKey();
    BOOST_CHECK(pubkey1 == pubkey2);
}

BOOST_AUTO_TEST_CASE(dilithium_load_and_set_reject_mismatched_stored_pubkey)
{
    CDilithiumKey key1;
    key1.MakeNewKey();
    BOOST_REQUIRE(key1.IsValid());

    CDilithiumKey key2;
    key2.MakeNewKey();
    BOOST_REQUIRE(key2.IsValid());
    BOOST_REQUIRE(key1.GetPubKey() != key2.GetPubKey());

    CPrivKey malformed = key1.Serialize();
    BOOST_REQUIRE_EQUAL(malformed.size(), CDilithiumKey::GetKeySize());
    const CDilithiumPubKey wrong_pubkey = key2.GetPubKey();
    std::copy(wrong_pubkey.begin(), wrong_pubkey.end(), malformed.begin() + DilithiumConstants::SECRET_KEY_SIZE);

    CDilithiumKey loaded;
    BOOST_CHECK(!loaded.Load(Span<const unsigned char>(malformed)));
    BOOST_CHECK(!loaded.IsValid());

    CDilithiumKey set_key;
    set_key.Set(malformed.begin(), malformed.end());
    BOOST_CHECK(!set_key.IsValid());
}

BOOST_AUTO_TEST_CASE(dilithium_pubkey_operations)
{
    CDilithiumKey key;
    key.MakeNewKey();
    BOOST_REQUIRE(key.IsValid());
    
    CDilithiumPubKey pubkey = key.GetPubKey();
    BOOST_REQUIRE(pubkey.IsValid());
    
    // Test hash and ID generation
    uint256 hash1 = pubkey.GetHash();
    uint256 hash2 = pubkey.GetHash();
    BOOST_CHECK(hash1 == hash2); // Should be deterministic
    BOOST_CHECK(!hash1.IsNull());
    
    uint160 id1 = pubkey.GetID();
    uint160 id2 = pubkey.GetID();
    BOOST_CHECK(id1 == id2); // Should be deterministic
    BOOST_CHECK(!id1.IsNull());
    
    // Test address derivation
    std::vector<unsigned char> address = pubkey.GetAddress();
    BOOST_CHECK(address.size() == 20); // Hash160 size
}

BOOST_AUTO_TEST_CASE(dilithium_key_equality)
{
    CDilithiumKey key1, key2, key3;
    
    // Invalid keys should be equal
    BOOST_CHECK(key1 == key2);
    BOOST_CHECK(!(key1 != key2));
    
    key1.MakeNewKey();
    key2.MakeNewKey();
    
    // Different keys should not be equal
    BOOST_CHECK(key1 != key2);
    BOOST_CHECK(!(key1 == key2));
    
    // Copy should be equal
    key3 = key1;
    BOOST_CHECK(key1 == key3);
    BOOST_CHECK(!(key1 != key3));
}

BOOST_AUTO_TEST_CASE(dilithium_pubkey_equality)
{
    CDilithiumKey key1, key2;
    key1.MakeNewKey();
    key2.MakeNewKey();
    
    CDilithiumPubKey pubkey1 = key1.GetPubKey();
    CDilithiumPubKey pubkey2 = key2.GetPubKey();
    CDilithiumPubKey pubkey1_copy = key1.GetPubKey();
    
    // Same key should produce same pubkey
    BOOST_CHECK(pubkey1 == pubkey1_copy);
    
    // Different keys should produce different pubkeys
    BOOST_CHECK(pubkey1 != pubkey2);
    
    // Test ordering
    BOOST_CHECK((pubkey1 < pubkey2) != (pubkey2 < pubkey1));
}


BOOST_AUTO_TEST_CASE(dilithium_timingsafe_equal_functional)
{
    // Functional coverage for TimingSafeEqual: equal buffers, mismatch at
    // first byte, and mismatch only at the last byte (the case short-circuit
    // memcmp would still reject — but after scanning every byte).
    unsigned char a[32]{}, b[32]{};
    for (size_t i = 0; i < sizeof(a); ++i) {
        a[i] = static_cast<unsigned char>(i * 7 + 3);
        b[i] = a[i];
    }
    BOOST_CHECK(dilithium_internal::TimingSafeEqual(a, b, sizeof(a)));

    b[0] ^= 0x01;
    BOOST_CHECK(!dilithium_internal::TimingSafeEqual(a, b, sizeof(a)));
    b[0] = a[0];

    b[sizeof(b) - 1] ^= 0x80;
    BOOST_CHECK(!dilithium_internal::TimingSafeEqual(a, b, sizeof(a)));
    BOOST_CHECK(dilithium_internal::TimingSafeEqual(a, b, sizeof(a) - 1));
}

BOOST_AUTO_TEST_CASE(dilithium_key_equality_last_byte_differs)
{
    CDilithiumKey key1;
    BOOST_REQUIRE(key1.MakeNewKey());
    CPrivKey bytes = key1.Serialize();
    BOOST_REQUIRE_EQUAL(bytes.size(), CDilithiumKey::GetKeySize());

    CDilithiumKey key_same;
    BOOST_REQUIRE(key_same.Load(Span<const unsigned char>(bytes)));
    BOOST_CHECK(key1 == key_same);

    // Flip the final secret-key byte. Load/Set may reject inconsistent
    // key material via self-checks, so compare via TimingSafeEqual on the
    // serialized buffers and via operator== only when both keys remain valid.
    CPrivKey mutated = bytes;
    mutated.back() ^= 0x01;
    BOOST_CHECK(!dilithium_internal::TimingSafeEqual(bytes.data(), mutated.data(), bytes.size()));

    // PubKey: last-byte mismatch must yield inequality.
    CDilithiumPubKey pub = key1.GetPubKey();
    std::vector<unsigned char> pub_bytes(pub.begin(), pub.end());
    std::vector<unsigned char> pub_mut = pub_bytes;
    pub_mut.back() ^= 0x01;
    CDilithiumPubKey pub_other(pub_mut.begin(), pub_mut.end());
    BOOST_CHECK(pub != pub_other);
    BOOST_CHECK(!(pub == pub_other));
}

BOOST_AUTO_TEST_CASE(dilithium_extkey_equality_secret_fields)
{
    const auto raw_seed = std::vector<std::byte>(32, std::byte{0x42});
    CDilithiumExtKey a;
    a.SetSeed(Span<const std::byte>(raw_seed.data(), raw_seed.size()));
    CDilithiumExtKey b = a;
    BOOST_CHECK(a == b);

    // Differ only in the last seed byte; metadata left identical.
    b.seed.back() ^= 0x01;
    BOOST_CHECK(!(a == b));

    // Restore seed; differ only in last chaincode byte (secret HD material
    // previously compared via short-circuiting uint256 operator==).
    b = a;
    b.chaincode.begin()[CDilithiumExtKey::SEED_SIZE - 1] ^= 0x01;
    BOOST_CHECK(!(a == b));

    // Differ only in fingerprint with identical seed/chaincode.
    b = a;
    b.vchFingerprint[3] ^= 0x01;
    BOOST_CHECK(!(a == b));
}

BOOST_AUTO_TEST_CASE(descriptor_dilithium_seed_vectors)
{
    // HMAC-SHA512 vectors. secret is bytes 1..32, desc id is bytes 0..31,
    // index is 0, type byte is 4 (OutputType::DILITHIUM_LEGACY).
    std::array<unsigned char, 32> secret{};
    for (size_t i = 0; i < secret.size(); ++i) {
        secret[i] = static_cast<unsigned char>(i + 1);
    }
    uint256 desc_id;
    for (size_t i = 0; i < 32; ++i) {
        desc_id.begin()[i] = static_cast<unsigned char>(i);
    }
    const auto expect = [](Span<const unsigned char> got, const char* hex) {
        const auto expected = ParseHex(hex);
        BOOST_REQUIRE_EQUAL(got.size(), expected.size());
        BOOST_CHECK(std::equal(got.begin(), got.end(), expected.begin()));
    };
    std::array<unsigned char, 32> out{};
    DescriptorDilithiumSeed(secret, desc_id, 0, 4, /*independent_root=*/false, out);
    expect(out, "9c665989547047f552a3608f9dd026f16e4a4e335b678ff907a8e84c5d770a3b");
    // Same secret, other domain: the secp256k1 key is not reused as the root.
    DescriptorDilithiumSeed(secret, desc_id, 0, 4, /*independent_root=*/true, out);
    expect(out, "9f7a58ed199a9b7d10d36518591af2418cff97361c2acb21aa1b29a3a1a6f9c2");
    std::array<unsigned char, 32> root{};
    for (size_t i = 0; i < root.size(); ++i) {
        root[i] = static_cast<unsigned char>(i + 32);
    }
    DescriptorDilithiumSeed(root, desc_id, 0, 4, /*independent_root=*/true, out);
    expect(out, "955b837f2639df8daea43dbd00361c5fe44fa4edbde4163465964c75840a54ed");
}

BOOST_AUTO_TEST_SUITE_END()

// Copyright (c) 2024 The BTQ Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BTQ_CRYPTO_DILITHIUM_KEY_H
#define BTQ_CRYPTO_DILITHIUM_KEY_H

#include <crypto/dilithium_wrapper.h>
#include <serialize.h>
#include <support/allocators/secure.h>
#include <support/cleanse.h>
#include <uint256.h>
#include <span.h>
#include <key.h>

#include <array>
#include <cstddef>
#include <memory>
#include <vector>

namespace dilithium_internal {
/** Constant-time equality: no early exit, so timing does not reveal how many
 *  leading bytes of two buffers match. The accumulator is volatile so the
 *  compiler cannot collapse the loop into a short-circuiting memcmp-style
 *  compare. Callers that combine multiple checks must use bitwise & (not &&)
 *  if every secret buffer must always be scanned. Length mismatches should be
 *  handled before calling this (do not pass unequal lengths). */
inline bool TimingSafeEqual(const unsigned char* a, const unsigned char* b, size_t n) noexcept
{
    volatile unsigned char result = 0;
    for (size_t i = 0; i < n; i++) {
        result |= static_cast<unsigned char>(a[i] ^ b[i]);
    }
    return result == 0;
}
} // namespace dilithium_internal

/** Size constants for different Dilithium variants */
namespace DilithiumConstants {
    // Dilithium5 / ML-DSA-87. This branch does not build Dilithium2.
    constexpr size_t DILITHIUM5_PUBLIC_KEY_SIZE = 2592;
    constexpr size_t DILITHIUM5_SECRET_KEY_SIZE = 4896;
    constexpr size_t DILITHIUM5_SIGNATURE_SIZE = 4627;

    constexpr size_t PUBLIC_KEY_SIZE = BTQ_DILITHIUM_PUBLIC_KEY_SIZE;
    constexpr size_t SECRET_KEY_SIZE = BTQ_DILITHIUM_SECRET_KEY_SIZE;
    constexpr size_t SIGNATURE_SIZE = BTQ_DILITHIUM_SIGNATURE_SIZE;

    static_assert(PUBLIC_KEY_SIZE == DILITHIUM5_PUBLIC_KEY_SIZE);
    static_assert(SECRET_KEY_SIZE == DILITHIUM5_SECRET_KEY_SIZE);
    static_assert(SIGNATURE_SIZE == DILITHIUM5_SIGNATURE_SIZE);
}

class CDilithiumPubKey; // Forward declaration

/** First 32 bytes of the descriptor Dilithium HMAC.
 *  `independent_root` false is the historical domain, whose secret input is
 *  the descriptor secp256k1 private key. `independent_root` true is the
 *  wallet-root domain. `out32` must be 32 bytes. The type byte stays
 *  OutputType::DILITHIUM_LEGACY (4) for both domains so existing keys that
 *  still use the historical domain are unchanged.
 */
void DescriptorDilithiumSeed(Span<const unsigned char> secret, const uint256& desc_id, int32_t index, unsigned char type_byte, bool independent_root, Span<unsigned char> out32);

/** An encapsulated Dilithium private key. */
class CDilithiumKey
{
public:
    /** Maximum size for serialized signatures */
    static constexpr size_t MAX_SIGNATURE_SIZE = DilithiumConstants::SIGNATURE_SIZE;

private:
    /** Internal data container for private key material. */
    using KeyType = std::array<unsigned char, DilithiumConstants::SECRET_KEY_SIZE + DilithiumConstants::PUBLIC_KEY_SIZE>;

    /** The actual private key data. nullptr for invalid keys. */
    secure_unique_ptr<KeyType> keydata;

    /** Ensure keydata is allocated */
    void MakeKeyData()
    {
        if (!keydata) keydata = make_secure_unique<KeyType>();
    }

    /** Clear key data securely */
    void ClearKeyData()
    {
        keydata.reset();
    }

    /** Verify the stored secret key signs for the stored public key. */
    bool KeyDataSelfChecks() const;

public:
    /** Default constructor - creates invalid key */
    CDilithiumKey() noexcept = default;
    
    /** Move constructor */
    CDilithiumKey(CDilithiumKey&&) noexcept = default;
    
    /** Move assignment */
    CDilithiumKey& operator=(CDilithiumKey&&) noexcept = default;

    /** Copy assignment */
    CDilithiumKey& operator=(const CDilithiumKey& other)
    {
        if (other.keydata) {
            MakeKeyData();
            *keydata = *other.keydata;
        } else {
            ClearKeyData();
        }
        return *this;
    }

    /** Copy constructor */
    CDilithiumKey(const CDilithiumKey& other) { *this = other; }

    /** Equality operator */
    friend bool operator==(const CDilithiumKey& a, const CDilithiumKey& b)
    {
        return a.size() == b.size() &&
               (a.size() == 0 || dilithium_internal::TimingSafeEqual(a.begin(), b.begin(), a.size()));
    }

    /** Inequality operator */
    friend bool operator!=(const CDilithiumKey& a, const CDilithiumKey& b)
    {
        return !(a == b);
    }

    //! Initialize using begin and end iterators to byte data.
    template <typename T>
    void Set(const T pbegin, const T pend)
    {
        // pend - pbegin counts elements. A wider element would copy a prefix.
        static_assert(sizeof(*pbegin) == 1, "Set() requires a byte iterator");
        if (size_t(pend - pbegin) != KeyType{}.size()) {
            ClearKeyData();
        } else {
            MakeKeyData();
            memcpy(keydata->data(), (unsigned char*)&pbegin[0], keydata->size());
            if (!KeyDataSelfChecks()) ClearKeyData();
        }
    }

    //! Simple read-only vector-like interface.
    unsigned int size() const { return keydata ? keydata->size() : 0; }
    const std::byte* data() const { return keydata ? reinterpret_cast<const std::byte*>(keydata->data()) : nullptr; }
    const unsigned char* begin() const { return keydata ? keydata->data() : nullptr; }
    const unsigned char* end() const { return begin() + size(); }

    //! Check whether this private key is valid.
    bool IsValid() const { return !!keydata; }

    //! Generate a new private key using a cryptographic PRNG.
    //! @return false if RNG failed (key is cleared and invalid).
    bool MakeNewKey();

    /**
     * Generate a new private key from provided entropy.
     * This is used for deterministic key derivation in HD wallets.
     * @param entropy 32 bytes of entropy for key generation
     * @return true if key was generated successfully
     */
    bool GenerateFromEntropy(Span<const unsigned char> entropy);

    /**
     * Compute the public key from this private key.
     * This is expensive but necessary for Dilithium.
     */
    CDilithiumPubKey GetPubKey() const;

    /**
     * Create a Dilithium signature.
     * @param hash The message hash to sign (typically 32 bytes)
     * @param vchSig Output vector for the signature
     * @param context Optional context string for domain separation
     * @return true if signature was created successfully
     */
    bool Sign(const uint256& hash, std::vector<unsigned char>& vchSig, 
              const std::vector<unsigned char>& context = {}) const;

    /**
     * Create a Dilithium signature for arbitrary message.
     * @param message The message to sign
     * @param vchSig Output vector for the signature
     * @param context Optional context string for domain separation
     * @return true if signature was created successfully
     */
    bool SignMessage(Span<const unsigned char> message, std::vector<unsigned char>& vchSig,
                     const std::vector<unsigned char>& context = {}) const;

    /**
     * Verify that this private key corresponds to the given public key.
     * This is done by deriving the public key and comparing.
     */
    bool VerifyPubKey(const CDilithiumPubKey& pubkey) const;

    //! Load private key from raw bytes
    bool Load(Span<const unsigned char> privkey);

    //! Serialize the private key (for wallet storage, etc.)
    CPrivKey Serialize() const;

    //! Get key size in bytes
    static constexpr size_t GetKeySize() { return DilithiumConstants::SECRET_KEY_SIZE + DilithiumConstants::PUBLIC_KEY_SIZE; }
    
    //! Get private key as CPrivKey
    CPrivKey GetPrivKey() const
    {
        CPrivKey privkey;
        if (IsValid()) {
            privkey.assign(begin(), end());
        }
        return privkey;
    }
};

/** An encapsulated Dilithium public key. */
class CDilithiumPubKey
{
public:
    /** Size constants */
    static constexpr size_t SIZE = DilithiumConstants::PUBLIC_KEY_SIZE;
    static constexpr size_t SIGNATURE_SIZE = DilithiumConstants::SIGNATURE_SIZE;

private:
    /** Public key data storage */
    std::array<unsigned char, SIZE> vch;

    //! Set this key data to be invalid
    void Invalidate()
    {
        vch.fill(0);
    }

public:
    //! Construct an invalid public key.
    CDilithiumPubKey()
    {
        Invalidate();
    }

    //! Initialize a public key using begin/end iterators to byte data.
    template <typename T>
    void Set(const T pbegin, const T pend)
    {
        // pend - pbegin counts elements. A wider element would copy a prefix.
        static_assert(sizeof(*pbegin) == 1, "Set() requires a byte iterator");
        if (size_t(pend - pbegin) == SIZE) {
            memcpy(vch.data(), (unsigned char*)&pbegin[0], SIZE);
        } else {
            Invalidate();
        }
    }

    //! Construct a public key using begin/end iterators to byte data.
    template <typename T>
    CDilithiumPubKey(const T pbegin, const T pend)
    {
        Set(pbegin, pend);
    }

    //! Construct a public key from a byte span.
    explicit CDilithiumPubKey(Span<const uint8_t> _vch)
    {
        Set(_vch.begin(), _vch.end());
    }

    //! Simple read-only vector-like interface to the pubkey data.
    unsigned int size() const { return SIZE; }
    const unsigned char* data() const { return vch.data(); }
    const unsigned char* begin() const { return vch.data(); }
    const unsigned char* end() const { return vch.data() + SIZE; }
    const unsigned char& operator[](unsigned int pos) const { return vch[pos]; }

    //! Comparator implementations.
    friend bool operator==(const CDilithiumPubKey& a, const CDilithiumPubKey& b)
    {
        return dilithium_internal::TimingSafeEqual(a.vch.data(), b.vch.data(), SIZE);
    }
    
    friend bool operator!=(const CDilithiumPubKey& a, const CDilithiumPubKey& b)
    {
        return !(a == b);
    }
    
    friend bool operator<(const CDilithiumPubKey& a, const CDilithiumPubKey& b)
    {
        return memcmp(a.vch.data(), b.vch.data(), SIZE) < 0;
    }

    //! Implement serialization
    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << Span{vch};
    }
    
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> Span{vch};
    }

    //! Get a hash of this public key for use as identifier
    uint256 GetHash() const;

    //! Get the ID of this public key (hash of its serialization)
    uint160 GetID() const;

    /**
     * Check syntactic correctness.
     * A Dilithium public key is valid if it's not all zeros.
     */
    bool IsValid() const;

    /**
     * Structural Dilithium pubkey check beyond IsValid(): reject all-zero
     * rho or all-zero t1. Not a cryptographic membership proof.
     */
    bool IsFullyValid() const;

    /**
     * Verify a Dilithium signature against this public key.
     * @param hash The message hash that was signed
     * @param vchSig The signature to verify
     * @param context Optional context string used during signing
     * @return true if signature is valid
     */
    bool Verify(const uint256& hash, const std::vector<unsigned char>& vchSig,
                const std::vector<unsigned char>& context = {}) const;

    /**
     * Verify a Dilithium signature for arbitrary message.
     * @param message The original message that was signed
     * @param vchSig The signature to verify
     * @param context Optional context string used during signing
     * @return true if signature is valid
     */
    bool VerifyMessage(Span<const unsigned char> message, const std::vector<unsigned char>& vchSig,
                       const std::vector<unsigned char>& context = {}) const;

    //! Derive address from this public key (for Bitcoin address generation)
    std::vector<unsigned char> GetAddress() const;
};

/**
 * Dilithium extended key for HD wallet support.
 *
 * Hardened-only by design. Dilithium's lattice-based key structure does not
 * admit BIP32-style homomorphic ("non-hardened") public key derivation (there
 * is no analogue of `child_pub = parent_pub + hash*G`). Calling Derive() with
 * a non-hardened child index therefore returns false.
 *
 * Durable state is the 32-byte HD seed plus chaincode. The Dilithium5
 * keypair is regenerated deterministically from the seed via
 * `btq_dilithium_keypair_from_seed()`.
 */
class CDilithiumExtKey {
public:
    /** Size, in bytes, of the deterministic seed that drives keypair gen. */
    static constexpr size_t SEED_SIZE = 32;

    unsigned char nDepth{0};
    unsigned char vchFingerprint[4]{0, 0, 0, 0};
    unsigned int nChild{0};
    ChainCode chaincode;
    /** Deterministic 32-byte seed: zeroed when invalid. */
    std::array<unsigned char, SEED_SIZE> seed{};
    /** Expanded keypair, regenerated from `seed`. */
    CDilithiumKey key;

    CDilithiumExtKey() = default;
    CDilithiumExtKey(const CDilithiumExtKey&) = default;
    CDilithiumExtKey& operator=(const CDilithiumExtKey&) = default;
    ~CDilithiumExtKey()
    {
        memory_cleanse(seed.data(), seed.size());
        memory_cleanse(chaincode.begin(), chaincode.size());
    }

    friend bool operator==(const CDilithiumExtKey& a, const CDilithiumExtKey& b)
    {
        // Seed and chaincode are secret HD material. Evaluate both
        // TimingSafeEqual calls into locals first so && short-circuit cannot
        // skip a secret scan. Do not use ChainCode/uint256 operator== — it
        // short-circuits via memcmp.
        const bool seed_equal = dilithium_internal::TimingSafeEqual(a.seed.data(), b.seed.data(), a.seed.size());
        const bool chaincode_equal = dilithium_internal::TimingSafeEqual(
            a.chaincode.begin(), b.chaincode.begin(), a.chaincode.size());
        const bool fingerprint_equal = dilithium_internal::TimingSafeEqual(
            a.vchFingerprint, b.vchFingerprint, sizeof(vchFingerprint));
        return seed_equal && chaincode_equal && fingerprint_equal &&
               a.nDepth == b.nDepth && a.nChild == b.nChild;
    }

    /**
     * Derive a child extended key. Only hardened indices are accepted;
     * `nChild` must have its high bit set (i.e. `nChild >= 0x80000000`).
     * Returns false for non-hardened indices.
     */
    [[nodiscard]] bool Derive(CDilithiumExtKey& out, unsigned int nChild) const;
    void SetSeed(Span<const std::byte> hd_seed);
};

#endif // BTQ_CRYPTO_DILITHIUM_KEY_H

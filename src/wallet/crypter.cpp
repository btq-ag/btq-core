// Copyright (c) 2009-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/crypter.h>

#include <common/system.h>
#include <crypto/aes.h>
#include <crypto/dilithium_wrapper.h>
#include <crypto/sha256.h>
#include <crypto/sha512.h>
#include <hash.h>

#include <algorithm>
#include <vector>

namespace wallet {
int CCrypter::BytesToKeySHA512AES(const std::vector<unsigned char>& chSalt, const SecureString& strKeyData, int count, unsigned char *key,unsigned char *iv) const
{
    // This mimics the behavior of openssl's EVP_BytesToKey with an aes256cbc
    // cipher and sha512 message digest. Because sha512's output size (64b) is
    // greater than the aes256 block size (16b) + aes256 key size (32b),
    // there's no need to process more than once (D_0).

    if(!count || !key || !iv)
        return 0;

    unsigned char buf[CSHA512::OUTPUT_SIZE];
    CSHA512 di;

    di.Write((const unsigned char*)strKeyData.data(), strKeyData.size());
    di.Write(chSalt.data(), chSalt.size());
    di.Finalize(buf);

    for(int i = 0; i != count - 1; i++)
        di.Reset().Write(buf, sizeof(buf)).Finalize(buf);

    memcpy(key, buf, WALLET_CRYPTO_KEY_SIZE);
    memcpy(iv, buf + WALLET_CRYPTO_KEY_SIZE, WALLET_CRYPTO_IV_SIZE);
    memory_cleanse(buf, sizeof(buf));
    return WALLET_CRYPTO_KEY_SIZE;
}

bool CCrypter::SetKeyFromPassphrase(const SecureString& strKeyData, const std::vector<unsigned char>& chSalt, const unsigned int nRounds, const unsigned int nDerivationMethod)
{
    if (nRounds < 1 || chSalt.size() != WALLET_CRYPTO_SALT_SIZE)
        return false;

    int i = 0;
    if (nDerivationMethod == 0)
        i = BytesToKeySHA512AES(chSalt, strKeyData, nRounds, vchKey.data(), vchIV.data());

    if (i != (int)WALLET_CRYPTO_KEY_SIZE)
    {
        memory_cleanse(vchKey.data(), vchKey.size());
        memory_cleanse(vchIV.data(), vchIV.size());
        return false;
    }

    fKeySet = true;
    return true;
}

bool CCrypter::SetKey(const CKeyingMaterial& chNewKey, const std::vector<unsigned char>& chNewIV)
{
    if (chNewKey.size() != WALLET_CRYPTO_KEY_SIZE || chNewIV.size() != WALLET_CRYPTO_IV_SIZE)
        return false;

    memcpy(vchKey.data(), chNewKey.data(), chNewKey.size());
    memcpy(vchIV.data(), chNewIV.data(), chNewIV.size());

    fKeySet = true;
    return true;
}

bool CCrypter::Encrypt(const CKeyingMaterial& vchPlaintext, std::vector<unsigned char> &vchCiphertext) const
{
    if (!fKeySet)
        return false;

    // max ciphertext len for a n bytes of plaintext is
    // n + AES_BLOCKSIZE bytes
    vchCiphertext.resize(vchPlaintext.size() + AES_BLOCKSIZE);

    AES256CBCEncrypt enc(vchKey.data(), vchIV.data(), true);
    size_t nLen = enc.Encrypt(vchPlaintext.data(), vchPlaintext.size(), vchCiphertext.data());
    if(nLen < vchPlaintext.size())
        return false;
    vchCiphertext.resize(nLen);

    return true;
}

bool CCrypter::Decrypt(const std::vector<unsigned char>& vchCiphertext, CKeyingMaterial& vchPlaintext) const
{
    if (!fKeySet)
        return false;

    // plaintext will always be equal to or lesser than length of ciphertext
    int nLen = vchCiphertext.size();

    vchPlaintext.resize(nLen);

    AES256CBCDecrypt dec(vchKey.data(), vchIV.data(), true);
    nLen = dec.Decrypt(vchCiphertext.data(), vchCiphertext.size(), vchPlaintext.data());
    if(nLen == 0)
        return false;
    vchPlaintext.resize(nLen);
    return true;
}

bool EncryptSecret(const CKeyingMaterial& vMasterKey, const CKeyingMaterial &vchPlaintext, const uint256& nIV, std::vector<unsigned char> &vchCiphertext)
{
    CCrypter cKeyCrypter;
    std::vector<unsigned char> chIV(WALLET_CRYPTO_IV_SIZE);
    memcpy(chIV.data(), &nIV, WALLET_CRYPTO_IV_SIZE);
    if(!cKeyCrypter.SetKey(vMasterKey, chIV))
        return false;
    return cKeyCrypter.Encrypt(vchPlaintext, vchCiphertext);
}

bool DecryptSecret(const CKeyingMaterial& vMasterKey, const std::vector<unsigned char>& vchCiphertext, const uint256& nIV, CKeyingMaterial& vchPlaintext)
{
    CCrypter cKeyCrypter;
    std::vector<unsigned char> chIV(WALLET_CRYPTO_IV_SIZE);
    memcpy(chIV.data(), &nIV, WALLET_CRYPTO_IV_SIZE);
    if(!cKeyCrypter.SetKey(vMasterKey, chIV))
        return false;
    return cKeyCrypter.Decrypt(vchCiphertext, vchPlaintext);
}

bool DecryptKey(const CKeyingMaterial& vMasterKey, const std::vector<unsigned char>& vchCryptedSecret, const CPubKey& vchPubKey, CKey& key)
{
    CKeyingMaterial vchSecret;
    if(!DecryptSecret(vMasterKey, vchCryptedSecret, vchPubKey.GetHash(), vchSecret))
        return false;

    if (vchSecret.size() != 32)
        return false;

    key.Set(vchSecret.begin(), vchSecret.end(), vchPubKey.IsCompressed());
    return key.VerifyPubKey(vchPubKey);
}

// Dilithium key encryption/decryption functions
uint256 DeriveDilithiumKeyIV(const CKeyID& keyid)
{
    return Hash(Span{keyid});
}

static uint256 DeriveLegacyDilithiumKeyIV(const CKeyID& keyid)
{
    uint256 iv;
    std::copy(keyid.begin(), keyid.end(), iv.begin());
    return iv;
}

static bool SetDilithiumKeyFromSecret(const CKeyingMaterial& secret, const CKeyID& keyid, CDilithiumKey& key)
{
    if (secret.size() != CDilithiumKey::GetKeySize()) {
        return false;
    }

    CDilithiumKey candidate;
    candidate.Set(secret.begin(), secret.end());
    if (!candidate.IsValid() || CKeyID(candidate.GetPubKey().GetID()) != keyid) {
        return false;
    }
    std::vector<unsigned char> signature;
    if (!candidate.Sign(uint256::ONE, signature) || !candidate.GetPubKey().Verify(uint256::ONE, signature)) {
        return false;
    }

    key = candidate;
    return true;
}

bool EncryptDilithiumSecret(const CKeyingMaterial& vMasterKey, const CKeyingMaterial &vchPlaintext, const uint256& nIV, std::vector<unsigned char> &vchCiphertext)
{
    CCrypter cKeyCrypter;
    std::vector<unsigned char> chIV(WALLET_CRYPTO_IV_SIZE);
    memcpy(chIV.data(), &nIV, WALLET_CRYPTO_IV_SIZE);
    if(!cKeyCrypter.SetKey(vMasterKey, chIV))
        return false;
    return cKeyCrypter.Encrypt(vchPlaintext, vchCiphertext);
}

bool DecryptDilithiumSecret(const CKeyingMaterial& vMasterKey, const std::vector<unsigned char>& vchCiphertext, const uint256& nIV, CKeyingMaterial& vchPlaintext)
{
    CCrypter cKeyCrypter;
    std::vector<unsigned char> chIV(WALLET_CRYPTO_IV_SIZE);
    memcpy(chIV.data(), &nIV, WALLET_CRYPTO_IV_SIZE);
    if(!cKeyCrypter.SetKey(vMasterKey, chIV))
        return false;
    return cKeyCrypter.Decrypt(vchCiphertext, vchPlaintext);
}

bool DecryptDilithiumKey(const CKeyingMaterial& vMasterKey, const std::vector<unsigned char>& vchCryptedSecret, const CKeyID& keyid, CDilithiumKey& key)
{
    CKeyingMaterial vchSecret;
    if (DecryptDilithiumSecret(vMasterKey, vchCryptedSecret, DeriveDilithiumKeyIV(keyid), vchSecret) &&
        SetDilithiumKeyFromSecret(vchSecret, keyid, key)) {
        return true;
    }

    vchSecret.clear();
    return DecryptDilithiumSecret(vMasterKey, vchCryptedSecret, DeriveLegacyDilithiumKeyIV(keyid), vchSecret) &&
           SetDilithiumKeyFromSecret(vchSecret, keyid, key);
}

uint256 ComputeDilithiumRootID(Span<const unsigned char> root)
{
    static constexpr unsigned char domain[] = "BTQ/dilithium-root-id/v1";
    uint256 out;
    CSHA256()
        .Write(domain, sizeof(domain) - 1)
        .Write(root.data(), root.size())
        .Finalize(out.begin());
    return out;
}

uint256 DeriveDilithiumRootIV(const uint256& root_id)
{
    static constexpr unsigned char domain[] = "BTQ/dilithium-root-iv/v1";
    uint256 out;
    CSHA256()
        .Write(domain, sizeof(domain) - 1)
        .Write(root_id.begin(), root_id.size())
        .Finalize(out.begin());
    return out;
}

bool EncryptDilithiumRoot(const CKeyingMaterial& vMasterKey, Span<const unsigned char> root, const uint256& root_id, std::vector<unsigned char>& vchCryptedRoot)
{
    if (root.size() != BTQ_DILITHIUM_SEED_SIZE || root_id.IsNull() || ComputeDilithiumRootID(root) != root_id) {
        return false;
    }
    CKeyingMaterial plaintext(root.begin(), root.end());
    return EncryptDilithiumSecret(vMasterKey, plaintext, DeriveDilithiumRootIV(root_id), vchCryptedRoot);
}

bool DecryptDilithiumRoot(const CKeyingMaterial& vMasterKey, const std::vector<unsigned char>& vchCryptedRoot, const uint256& root_id, CKeyingMaterial& root_out)
{
    root_out.clear();
    if (vchCryptedRoot.empty() || root_id.IsNull()) {
        return false;
    }
    CKeyingMaterial plaintext;
    if (!DecryptDilithiumSecret(vMasterKey, vchCryptedRoot, DeriveDilithiumRootIV(root_id), plaintext)) {
        return false;
    }
    if (plaintext.size() != BTQ_DILITHIUM_SEED_SIZE || ComputeDilithiumRootID(plaintext) != root_id) {
        plaintext.clear();
        return false;
    }
    root_out = std::move(plaintext);
    return true;
}
} // namespace wallet

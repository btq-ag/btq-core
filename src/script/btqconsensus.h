// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BTQ_SCRIPT_BTQCONSENSUS_H
#define BTQ_SCRIPT_BTQCONSENSUS_H

#include <stdint.h>

#if defined(BUILD_BTQ_INTERNAL) && defined(HAVE_CONFIG_H)
#include <config/btq-config.h>
  #if defined(_WIN32)
    #if defined(HAVE_DLLEXPORT_ATTRIBUTE)
      #define EXPORT_SYMBOL __declspec(dllexport)
    #else
      #define EXPORT_SYMBOL
    #endif
  #elif defined(HAVE_DEFAULT_VISIBILITY_ATTRIBUTE)
    #define EXPORT_SYMBOL __attribute__ ((visibility ("default")))
  #endif
#elif defined(MSC_VER) && !defined(STATIC_LIBBTQCONSENSUS)
  #define EXPORT_SYMBOL __declspec(dllimport)
#endif

#ifndef EXPORT_SYMBOL
  #define EXPORT_SYMBOL
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define BTQCONSENSUS_API_VER 3

typedef enum btqconsensus_error_t
{
    btqconsensus_ERR_OK = 0,
    btqconsensus_ERR_TX_INDEX,
    btqconsensus_ERR_TX_SIZE_MISMATCH,
    btqconsensus_ERR_TX_DESERIALIZE,
    btqconsensus_ERR_AMOUNT_REQUIRED,
    btqconsensus_ERR_INVALID_FLAGS,
    btqconsensus_ERR_SPENT_OUTPUTS_REQUIRED,
    btqconsensus_ERR_SPENT_OUTPUTS_MISMATCH
} btqconsensus_error;

/** Script verification flags */
enum
{
    btqconsensus_SCRIPT_FLAGS_VERIFY_NONE                = 0,
    btqconsensus_SCRIPT_FLAGS_VERIFY_P2SH                = (1U << 0), // evaluate P2SH (BIP16) subscripts
    btqconsensus_SCRIPT_FLAGS_VERIFY_DERSIG              = (1U << 2), // enforce strict DER (BIP66) compliance
    btqconsensus_SCRIPT_FLAGS_VERIFY_NULLDUMMY           = (1U << 4), // enforce NULLDUMMY (BIP147)
    btqconsensus_SCRIPT_FLAGS_VERIFY_CHECKLOCKTIMEVERIFY = (1U << 9), // enable CHECKLOCKTIMEVERIFY (BIP65)
    btqconsensus_SCRIPT_FLAGS_VERIFY_CHECKSEQUENCEVERIFY = (1U << 10), // enable CHECKSEQUENCEVERIFY (BIP112)
    btqconsensus_SCRIPT_FLAGS_VERIFY_WITNESS             = (1U << 11), // enable WITNESS (BIP141)
    btqconsensus_SCRIPT_FLAGS_VERIFY_TAPROOT             = (1U << 17), // enable TAPROOT (BIPs 341 & 342)
    btqconsensus_SCRIPT_FLAGS_VERIFY_DILITHIUM          = (1U << 21), // enable Dilithium signature validation
    btqconsensus_SCRIPT_FLAGS_VERIFY_P2MR                = (1U << 22), // enable P2MR (witness v2); needs spent outputs
    btqconsensus_SCRIPT_FLAGS_VERIFY_DILITHIUM_P2MR_ONLY = (1U << 23), // Dilithium opcodes only in P2MR tapscript
    btqconsensus_SCRIPT_FLAGS_VERIFY_DILITHIUM_LIMITS   = (1U << 24), // 2829 validation weight per P2MR Dilithium5 check
    btqconsensus_SCRIPT_FLAGS_VERIFY_ALL                 = btqconsensus_SCRIPT_FLAGS_VERIFY_P2SH | btqconsensus_SCRIPT_FLAGS_VERIFY_DERSIG |
                                                               btqconsensus_SCRIPT_FLAGS_VERIFY_NULLDUMMY | btqconsensus_SCRIPT_FLAGS_VERIFY_CHECKLOCKTIMEVERIFY |
                                                               btqconsensus_SCRIPT_FLAGS_VERIFY_CHECKSEQUENCEVERIFY | btqconsensus_SCRIPT_FLAGS_VERIFY_WITNESS |
                                                               btqconsensus_SCRIPT_FLAGS_VERIFY_TAPROOT | btqconsensus_SCRIPT_FLAGS_VERIFY_DILITHIUM |
                                                               btqconsensus_SCRIPT_FLAGS_VERIFY_P2MR | btqconsensus_SCRIPT_FLAGS_VERIFY_DILITHIUM_P2MR_ONLY |
                                                               btqconsensus_SCRIPT_FLAGS_VERIFY_DILITHIUM_LIMITS
};

typedef struct {
    const unsigned char *scriptPubKey;
    unsigned int scriptPubKeySize;
    int64_t value;
} UTXO;

/// Returns 1 if the input nIn of the serialized transaction pointed to by
/// txTo correctly spends the scriptPubKey pointed to by scriptPubKey under
/// the additional constraints specified by flags.
/// If not nullptr, err will contain an error/success code for the operation
EXPORT_SYMBOL int btqconsensus_verify_script(const unsigned char *scriptPubKey, unsigned int scriptPubKeyLen,
                                                 const unsigned char *txTo        , unsigned int txToLen,
                                                 unsigned int nIn, unsigned int flags, btqconsensus_error* err);

EXPORT_SYMBOL int btqconsensus_verify_script_with_amount(const unsigned char *scriptPubKey, unsigned int scriptPubKeyLen, int64_t amount,
                                    const unsigned char *txTo        , unsigned int txToLen,
                                    unsigned int nIn, unsigned int flags, btqconsensus_error* err);

EXPORT_SYMBOL int btqconsensus_verify_script_with_spent_outputs(const unsigned char *scriptPubKey, unsigned int scriptPubKeyLen, int64_t amount,
                                    const unsigned char *txTo        , unsigned int txToLen,
                                    const UTXO *spentOutputs, unsigned int spentOutputsLen,
                                    unsigned int nIn, unsigned int flags, btqconsensus_error* err);

EXPORT_SYMBOL unsigned int btqconsensus_version();

#ifdef __cplusplus
} // extern "C"
#endif

#undef EXPORT_SYMBOL

#endif // BTQ_SCRIPT_BTQCONSENSUS_H

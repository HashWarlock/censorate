#pragma once
#include "host.hpp"
#ifdef _WIN32
#include <bcrypt.h>
#elif defined(__APPLE__)
#include <CommonCrypto/CommonDigest.h>
#else
#include <openssl/sha.h>
#endif

namespace app {
inline string digest(const string& bytes) {
    unsigned char hash[32];
#ifdef _WIN32
    BCRYPT_ALG_HANDLE alg=nullptr;
    BCRYPT_HASH_HANDLE ctx=nullptr;
    const bool ok=BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,nullptr,0)==0 &&
        BCryptCreateHash(alg,&ctx,nullptr,0,nullptr,0,0)==0 &&
        BCryptHashData(ctx,(PUCHAR)bytes.data(),ULONG(bytes.size()),0)==0 &&
        BCryptFinishHash(ctx,hash,sizeof hash,0)==0;
    if (ctx) BCryptDestroyHash(ctx);
    if (alg) BCryptCloseAlgorithmProvider(alg,0);
#elif defined(__APPLE__)
    const bool ok=CC_SHA256(bytes.data(),CC_LONG(bytes.size()),hash)!=nullptr;
#else
    const bool ok=SHA256(reinterpret_cast<const unsigned char*>(bytes.data()),bytes.size(),hash)!=nullptr;
#endif
    if (!ok) throw Error("Cannot hash controller document.");
    string hex;
    for(auto b:hash) {
        hex.push_back("0123456789abcdef"[b>>4]);
        hex.push_back("0123456789abcdef"[b&15]);
    }
    return hex;
}

} // namespace app

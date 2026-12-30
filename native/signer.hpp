#pragma once
// Exporters only. Private keys never enter the capture, viewer or MCP processes.
#include "registry.hpp"
#include <openssl/pem.h>

namespace app {
using nac::require;
inline string hex(const unsigned char* bytes,size_t size) {
    string text;
    for(size_t i=0;i<size;++i) {
        text+="0123456789abcdef"[bytes[i]>>4];
        text+="0123456789abcdef"[bytes[i]&15];
    }
    return text;
}
struct Signer {
    std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> key{nullptr,EVP_PKEY_free};
    string pin;
    explicit Signer(const string& file) {
        auto pem=ConfigFile(file).bytes(true);
        std::unique_ptr<BIO,decltype(&BIO_free)> input(BIO_new_mem_buf(pem.data(),int(pem.size())),BIO_free);
        require(bool(input));
        key.reset(PEM_read_bio_PrivateKey(input.get(),nullptr,[](char*,int,int,void*){return 0;},nullptr));
        OPENSSL_cleanse(pem.data(),pem.size());
        require(key && EVP_PKEY_is_a(key.get(),"ED25519"),"Expected a private Ed25519 PEM.");
        unsigned char data[32];
        size_t size=sizeof data;
        require(EVP_PKEY_get_raw_public_key(key.get(),data,&size)==1 && size==sizeof data);
        pin=hex(data,size);
    }
    string sign(const string& body) const {
        unsigned char sig[64];
        size_t size=sizeof sig;
        std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
        require(ctx && EVP_DigestSignInit(ctx.get(),nullptr,nullptr,nullptr,key.get())==1);
        require(EVP_DigestSign(ctx.get(),sig,&size,reinterpret_cast<const unsigned char*>(body.data()),body.size())==1
                && size==sizeof sig && body.size()+129<=nac::max_file);
        return hex(sig,size)+"\n"+body;
    }
};
}

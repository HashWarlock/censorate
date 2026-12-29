// File access is an operator-only native boundary. Never accept a device
// address, credential, command, capture, MCP argument or controller URL.
#include "registry.hpp"
#include "../controller/profile.hpp"
#include "../controller/recovery.hpp"
#include <iostream>
#ifdef _WIN32
#include <bcrypt.h>
#elif defined(__APPLE__)
#include <CommonCrypto/CommonDigest.h>
#else
#include <openssl/sha.h>
#endif

namespace app {
namespace {
string digest(const string& bytes) {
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

string bundled(const string& relative) {
#ifdef _WIN32
    const auto path=utf8((root/relative).c_str());
#else
    const auto path=(root/relative).string();
#endif
    return ConfigFile(path).bytes();
}
} // namespace

Json controller_check(const string& profile,const string& target) {
    const auto raw=ConfigFile(profile).bytes();
    const auto expected=target.empty()?string():ConfigFile(target).bytes();
    return controller::review(raw,target.empty()?nullptr:&expected,digest);
}

// Only the reviewed example list is bundled. Custom files remain private to
// the caller and never become part of the local viewer or its search path.
Json controller_examples() {
    auto list=controller::parse(bundled("profiles/catalog.json"));
    controller::check(list.is_array() && !list.empty() && list.size()<=32,"Invalid controller catalog.");
    Json result=Json::array();
    std::set<string> ids;
    for(const auto& entry:list) {
        const string id=entry;
        controller::check(controller::token(id,"abcdefghijklmnopqrstuvwxyz0123456789-",48) &&
                          ids.insert(id).second,"Invalid controller catalog entry.");
        auto raw=bundled("profiles/"+id+".v1.json");
        auto expected=bundled("profiles/targets/"+id+".json");
        auto report=controller::review(raw,&expected,digest);
        controller::check(report.at("profile").at("id")==id && report.at("status")=="compatible",
                          "Bundled controller profile failed its target check.");
        result.push_back({{"id",id},{"raw",std::move(raw)},{"expected",std::move(expected)}});
    }
    return result;
}

Json recovery_check(const string& path) {
    try { return recovery::review(ConfigFile(path).bytes(),digest); }
    catch(const std::exception&) {throw Error("Invalid or unreadable recovery journal.");}
}

int controllers(int argc,char** argv) {
    Json result;
    if(argc==4 && string_view(argv[2])=="recovery" && *argv[3]) {
        result=recovery_check(argv[3]);
    } else if (argc==3 && string_view(argv[2])=="list") {
        result=Json::array();
        for(const auto& pair:controller_examples()) {
            const auto profile=controller::document(pair.at("raw"),false);
            result.push_back({{"id",profile.at("id")},{"revision",profile.at("revision")},
                {"target",profile.at("target")},{"driver",profile.at("driver")},
                {"sha256",digest(pair.at("raw"))},{"labOnly",true},{"hardwareVerified",false}});
        }
    } else if (argc==4 && string_view(argv[2])=="inspect" && *argv[3]) {
        result=controller_check(argv[3],{});
    } else if (argc==5 && string_view(argv[2])=="check" && *argv[3] && *argv[4]) {
        result=controller_check(argv[3],argv[4]);
    } else {
        throw Error("Use controllers list, controllers inspect PROFILE, controllers check PROFILE TARGET or controllers recovery FILE.");
    }
    std::cout<<result.dump(2)<<'\n';
    return result.is_object() && (result.value("status","")=="blocked" || result.value("attention",false)) ? 2 : 0;
}
} // namespace app

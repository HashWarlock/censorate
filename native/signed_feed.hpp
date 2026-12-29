#pragma once
#include "registry.hpp"
#ifdef __linux__
#include <openssl/evp.h>

namespace app {
// One verifier and one process-local high-water mark per independent issuer.
// Verify the exact bytes before parsing. Never cache the previous document.
class SignedFeed {
    string path,key,previous;
    uint64_t sequence=0,issued=0,clock=0;
    static string unhex(const string& hex,size_t n) {
        nac::require(hex.size()==2*n && hex.find_first_not_of("0123456789abcdef")==string::npos);
        string bytes;
        auto value=[](char c){return c<='9'?c-'0':c-'a'+10;};
        for(size_t i=0;i<hex.size();i+=2)bytes+=char((value(hex[i])<<4)|value(hex[i+1]));
        return bytes;
    }
    static const unsigned char* ptr(const string& s) {return reinterpret_cast<const unsigned char*>(s.data());}
    bool valid(const string& sig,const string& text) const {
        using P=std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)>;
        using C=std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)>;
        P k(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519,nullptr,ptr(key),key.size()),EVP_PKEY_free);
        C ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
        return k && ctx && EVP_DigestVerifyInit(ctx.get(),nullptr,nullptr,nullptr,k.get())==1 &&
               EVP_DigestVerify(ctx.get(),ptr(sig),sig.size(),ptr(text),text.size())==1;
    }
public:
    static Json parse(const string& payload) {
        using namespace nac;
        require(payload.find('\0')==string::npos);
        std::vector<std::set<string>> seen;
        auto doc=Json::parse(payload,[&](int depth,Json::parse_event_t type,Json& v){
            require(depth<8);
            if(type==Json::parse_event_t::object_start)seen.emplace_back();
            if(type==Json::parse_event_t::key)require(seen.back().insert(v.get<string>()).second);
            if(type==Json::parse_event_t::object_end)seen.pop_back();
            return true;
        });
        return doc;
    }
    // Validate an existing publication before a publisher replaces it.
    Json previousDocument(const string& bytes) const {
        nac::require(bytes.size()>130 && bytes[128]=='\n');
        string payload=bytes.substr(129);
        nac::require(valid(unhex(bytes.substr(0,128),64),payload));
        return parse(payload);
    }
    static uint64_t num(const Json& v,uint64_t limit=4294967295ull) {
        nac::require(v.is_number_unsigned() && v.get<uint64_t>()>0 && v.get<uint64_t>()<=limit);
        return v;
    }
    static bool segment(const string& vlan) {
        return vlan=="untagged" || (!vlan.empty() && vlan.size()<=4 && vlan.front()!='0' &&
            vlan.find_first_not_of("0123456789")==string::npos && std::stoul(vlan)<=4094);
    }
    void configure(const string& file,const string& issuer) {
        nac::require(!file.empty() && nac::hex64(issuer),"A signed export requires a file and a pinned Ed25519 public key.");
        path=file;
        key=unhex(issuer,32);
    }
    template<class Normalize>
    Json read(uint64_t now,const Json& site,const string& device,const string& schema,Normalize normalize,
              const string& alternative={}) {
        using namespace nac;
        Json result={{"status","unavailable"}};
        if(clock>now){ result["status"]="clock_error";return result; }
        clock=now;
        try {
            string envelope=ConfigFile(path).bytes(true);
            result["status"]="invalid_signature";
            if(envelope.size()<131 || envelope[128]!='\n')return result;
            string sig=unhex(envelope.substr(0,128),64),payload=envelope.substr(129);
            if(!valid(sig,payload))return result;
            result["status"]="invalid_feed";
            auto doc=parse(payload);
            require((doc.at("schema")==schema || (!alternative.empty() && doc.at("schema")==alternative)) && label(doc.at("NAS-Identifier")));
            auto next=num(doc.at("sequence"),9007199254740991ull),when=num(doc.at("issued"));
            require(doc.at("sessions").is_array() && doc.at("sessions").size()<=128);
            if(doc.at("site")!=site || doc.at("interface")!=device) {
                result["status"]="wrong_scope";return result;
            }
            if(when>now || now-when>=30){result["status"]="feed_stale";return result;}
            if(next<sequence || when<issued || (next==sequence && sig!=previous)){
                result["status"]="rollback";return result;
            }
            auto rows=normalize(doc,when);
            sequence=next; previous=sig; issued=when;
            result["sessions"]=std::move(rows);
            result["status"]="ready";
            result["issued"]=when;result["sequence"]=next;
            result["nas"]=doc.at("NAS-Identifier");
            return result;
        } catch(const std::exception&) {
            // Do not echo filenames, packet text or parser exceptions.
            return result;
        }
    }
};

inline void validateRadiusRow(const Json& s,uint64_t when,bool v2) {
    using namespace nac;
    Json fields=s;
    if(v2) {
        const auto& status=s.at("Auth-Status");
        require(status=="verified" || status=="revoked" || status=="unknown");
        const bool verified=status=="verified";
        require(s.at("Cert-Verified")==verified);
        if(verified)require(!s.at("Cert-SHA256").is_null() && s.at("EAP-Type")=="TLS");
        else require(s.at("Cert-SHA256").is_null() && s.at("Managed")==false);
        fields.erase("Auth-Status");
    }
    shape(fields,{"Acct-Session-Id","NAS-Port-Id","Calling-Station-Id","Tunnel-Private-Group-Id",
         "Acct-Status-Type","Filter-Id","EAP-Type","Cert-Verified","Cert-SHA256",
         "Managed","Start-Time","Event-Timestamp","Expires-At"});
    for(auto k:{"Acct-Session-Id","NAS-Port-Id","Filter-Id"})require(label(s.at(k)));
    string sender=s.at("Calling-Station-Id");
    string vlan=s.at("Tunnel-Private-Group-Id"),state=s.at("Acct-Status-Type");
    require(mac(sender) && (state=="Start" || state=="Interim-Update" || state=="Stop"));
    require(SignedFeed::segment(vlan));
    require(s.at("Managed").is_boolean() && s.at("Cert-Verified").is_boolean() && label(s.at("EAP-Type")));
    const auto& cert=s.at("Cert-SHA256");
    require(cert.is_null() || hex64(cert));
    auto start=SignedFeed::num(s.at("Start-Time")),updated=SignedFeed::num(s.at("Event-Timestamp")),expires=SignedFeed::num(s.at("Expires-At"));
    require(start<=updated && updated<=when && expires>start);
}

inline Json validateReadback(const Json& doc,uint64_t when) {
    using namespace nac;
    shape(doc,{"schema","sequence","issued","site","interface","NAS-Identifier",
               "target","targetSha256","sessions"});
    const auto& target=doc.at("target");
    shape(target,{"subtype","vendor","model","software"});
    require(hex64(doc.at("targetSha256")));
    auto rows=doc.at("sessions");
    for(const auto& row:rows) {
        shape(row,{"id","port","mac","segment","start","roleValue"});
        require(label(row.at("id")) && label(row.at("port")) && mac(row.at("mac")));
        require(SignedFeed::segment(row.at("segment")) && SignedFeed::num(row.at("start"))<=when);
        const string value=row.at("roleValue");
        require(!value.empty() && value.size()<=63 &&
                value.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")==string::npos);
    }
    return rows;
}

} // namespace app
#endif

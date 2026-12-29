#pragma once
#include "registry.hpp"
#include "review.hpp"
#ifdef __linux__
#include <openssl/evp.h>
#endif

namespace app {
// The operator pins an Ed25519 public key independently of the feed. A
// complete snapshot replaces all sessions. Never reuse a last good result.
class Radius {
    string path,key,previous;
    uint64_t sequence=0,issued=0,clock=0;
    // A previous export is context only. The rollback high-water mark above
    // survives gaps even when this short comparison history is discarded.
    Json lastRoles,changes;
    void changesSince(Json& rows,const Json& cfg,const Json& result,uint64_t next,
                      const string& nas,uint64_t now) {
        const auto& coverage=result.at("coverage");
        if(coverage.at("loss")==true) {forget();return;}
        const auto scope=Json::array({cfg.at("site"),cfg.at("version"),nas,coverage.at("interface"),coverage.at("scope")});
        if(!lastRoles.is_null() && lastRoles.at("scope")!=scope)forget();
        if(lastRoles.is_null() || next!=sequence) {
            Json eligible=Json::object();
            std::map<string,unsigned> ids,ports,macs;
            for(const auto& s:rows) {
                ++ids[s.at("id")];
                if(s.at("state")=="active" && s.at("expires")>now) {
                    ++ports[s.at("port")];++macs[s.at("mac")];
                }
            }
            changes=Json::object();
            for(const auto& s:rows) {
                const string id=s.at("id");
                const uint64_t updated=s.at("updated");
                if(ids[id]!=1 || ports[s.at("port")]!=1 || macs[s.at("mac")]!=1 ||
                   s.at("binding")!="matched" || s.at("state")!="active" ||
                   s.at("expires")<=now || now-updated>=90)continue;
                const auto key=Json::array({s.at("asset"),s.at("mac"),s.at("port"),s.at("segment"),s.at("start")});
                eligible[id]={{"key",key},{"role",s.at("role")},{"updated",updated},{"expires",s.at("expires")}};
                if(lastRoles.is_null() || !lastRoles.at("rows").contains(id))continue;
                const auto& before=lastRoles.at("rows").at(id);
                const uint64_t at=before.at("updated");
                if(before.at("key")==key && before.at("role")!=s.at("role") && at<updated &&
                   now-at<90 && before.at("expires")>now) {
                    changes[id]={{"from",before.at("role")},{"to",s.at("role")},{"updated",at},
                                 {"previousSequence",sequence},{"until",std::min(at+90,before.at("expires").get<uint64_t>())}};
                }
            }
            lastRoles={{"scope",scope},{"rows",std::move(eligible)}};
        }
        for(auto& s:rows) {
            const string id=s.at("id");
            if(changes.contains(id) && changes.at(id).at("until")>now)s["roleChange"]=changes.at(id);
        }
    }
#ifdef __linux__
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
    static uint64_t num(const Json& v,uint64_t limit=4294967295ull) {
        nac::require(v.is_number_unsigned() && v.get<uint64_t>()>0 && v.get<uint64_t>()<=limit);
        return v;
    }
    // Match a pinned device certificate to exactly one active registration
    // at this site. Never return certificate material or the signed document.
    static Json normalize(const Json& s,const Json& cfg,uint64_t when) {
        using namespace nac;
        shape(s,{"Acct-Session-Id","NAS-Port-Id","Calling-Station-Id","Tunnel-Private-Group-Id",
             "Acct-Status-Type","Filter-Id","EAP-Type","Cert-Verified","Cert-SHA256",
             "Managed","Start-Time","Event-Timestamp","Expires-At"});
        for(auto k:{"Acct-Session-Id","NAS-Port-Id","Filter-Id"})require(label(s.at(k)));
        string id=s.at("Acct-Session-Id"),port=s.at("NAS-Port-Id"),sender=s.at("Calling-Station-Id");
        string vlan=s.at("Tunnel-Private-Group-Id"),state=s.at("Acct-Status-Type");
        require(mac(sender) && (state=="Start" || state=="Interim-Update" || state=="Stop"));
        require(vlan=="untagged" || (!vlan.empty() && vlan.size()<=4 && vlan.front()!='0' &&
            vlan.find_first_not_of("0123456789")==string::npos && std::stoul(vlan)<=4094));
        require(s.at("Managed").is_boolean() && s.at("Cert-Verified").is_boolean() && label(s.at("EAP-Type")));
        const auto& cert=s.at("Cert-SHA256");
        require(cert.is_null() || hex64(cert));
        auto start=num(s.at("Start-Time")),updated=num(s.at("Event-Timestamp")),expires=num(s.at("Expires-At"));
        require(start<=updated && updated<=when && expires>start);
        string binding="unverified_auth";
        Json asset=nullptr;
        if(s.at("EAP-Type")=="TLS" && s.at("Cert-Verified")==true && !cert.is_null()) {
            binding="certificate_unknown";
            unsigned sameMac=0,matched=0;
            for(const auto& a:cfg.at("assets")) if(a.at("site")==cfg.at("site") && !a.at("retired").get<bool>()) {
                if(a.at("mac")==sender) ++sameMac;
                if(a.contains("fingerprint") && a.at("fingerprint")==cert) {
                    ++matched;
                    if(a.at("mac")==sender) asset=a.at("id");
                }
            }
            if(matched>1 || sameMac>1) {binding="registration_conflict";asset=nullptr;}
            else if(matched && !asset.is_null()) binding="matched";
            else if(sameMac || matched) binding="certificate_mismatch";
        }
        return {{"id",id},{"port",port},{"mac",sender},{"segment",vlan},
                {"state",state=="Stop"?"stopped":"active"},{"role",s.at("Filter-Id")},
                {"start",start},{"updated",updated},{"expires",expires},{"managed",s.at("Managed")},
                {"binding",binding},{"asset",asset}};
    }
#endif
public:
    void forget() {lastRoles=nullptr;changes=nullptr;}
    void configure(const string& file,const string& issuer) {
        if(file.empty() && issuer.empty())return;
#ifdef __linux__
        nac::require(!file.empty() && nac::hex64(issuer),"Use --radius FILE with a pinned --issuer Ed25519 public key.");
        path=file; key=unhex(issuer,32);
#else
        throw Error("Live RADIUS review requires Linux.");
#endif
    }
    bool enabled() const {return !path.empty();}
#ifdef __linux__
    Json read(const Json& cfg,const string& device,const string& scope,Json stats,size_t dropped) {
        using namespace nac;
        auto t=std::chrono::system_clock::now().time_since_epoch();
        uint64_t now=std::chrono::duration_cast<std::chrono::seconds>(t).count();
        bool loss=dropped || stats.at("captureDrops")>0 || stats.at("interfaceDrops")>0;
        stats["queueDrops"]=dropped;
        stats["scope"]=scope;
        stats["loss"]=loss;
        stats["interface"]=device;
        Json result={{"mode","radius"},{"status","unavailable"},{"now",now},{"coverage",stats}};
        struct ClearOnFailure {
            Radius& source;
            bool complete=false;
            ~ClearOnFailure(){if(!complete)source.forget();}
        } guard{*this};
        if(!enabled() || device.empty())return result;
        if(clock>now){ result["status"]="clock_error";return result; }
        clock=now;
        try {
            string envelope=ConfigFile(path).bytes(true);
            result["status"]="invalid_signature";
            if(envelope.size()<131 || envelope[128]!='\n')return result;
            string sig=unhex(envelope.substr(0,128),64),payload=envelope.substr(129);
            if(!valid(sig,payload))return result;
            result["status"]="invalid_feed";
            std::vector<std::set<string>> seen;
            auto doc=Json::parse(payload,[&](int depth,Json::parse_event_t type,Json& v){
                require(depth<8);
                if(type==Json::parse_event_t::object_start)seen.emplace_back();
                if(type==Json::parse_event_t::key)require(seen.back().insert(v.get<string>()).second);
                if(type==Json::parse_event_t::object_end)seen.pop_back();
                return true;
            });
            shape(doc,{"schema","sequence","issued","site","interface","NAS-Identifier","sessions"});
            require(doc.at("schema")=="censorate.radius.v1" && label(doc.at("NAS-Identifier")));
            auto next=num(doc.at("sequence"),9007199254740991ull),when=num(doc.at("issued"));
            require(doc.at("sessions").is_array() && doc.at("sessions").size()<=128);
            if(doc.at("site")!=cfg.at("site") || doc.at("interface")!=device) {
                result["status"]="wrong_scope";return result;
            }
            if(when>now || now-when>=30){result["status"]="feed_stale";return result;}
            if(next<sequence || when<issued || (next==sequence && sig!=previous)){
                result["status"]="rollback";return result;
            }
            Json rows=Json::array();
            std::map<string, unsigned> fingerprints;
            for(const auto& s:doc.at("sessions")) {
                rows.push_back(normalize(s,cfg,when));
                if(s.at("Acct-Status-Type")!="Stop" && s.at("Expires-At")>now &&
                   s.at("Cert-Verified")==true && s.at("EAP-Type")=="TLS" && !s.at("Cert-SHA256").is_null())
                    ++fingerprints[s.at("Cert-SHA256")];
            }
            // A second concurrent claim from a different MAC also invalidates
            // the first. Keep the certificate out of both downstream views.
            for(size_t i=0;i<rows.size();++i) {
                const auto& cert=doc.at("sessions").at(i).at("Cert-SHA256");
                if(!cert.is_null() && fingerprints[cert]>1) rows[i]["binding"]="session_conflict";
            }
            changesSince(rows,cfg,result,next,doc.at("NAS-Identifier"),now);
            sequence=next;previous=sig;issued=when;
            guard.complete=true;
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
#endif
};
} // namespace app

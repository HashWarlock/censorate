#pragma once
#include "readback.hpp"
#include "review.hpp"
#ifdef __linux__
#include "watch.hpp"
#endif

namespace app {
// The operator pins an Ed25519 public key independently of the feed. A
// complete snapshot replaces all sessions. Never reuse a last good result.
class Radius {
    bool configured=false;
    uint64_t sequence=0;
#ifdef __linux__
    SignedFeed source;
    Readback readback;
    std::unique_ptr<SessionWatch> watch;
#endif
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
    // Match a pinned device certificate to exactly one active registration
    // at this site. Never return certificate material or the signed document.
    static Json normalize(const Json& s,const Json& cfg,uint64_t when,bool v2) {
        using namespace nac;
        validateRadiusRow(s,when,v2);
        string id=s.at("Acct-Session-Id"),port=s.at("NAS-Port-Id"),sender=s.at("Calling-Station-Id");
        string vlan=s.at("Tunnel-Private-Group-Id"),state=s.at("Acct-Status-Type");
        const auto& cert=s.at("Cert-SHA256");
        auto start=s.at("Start-Time"),updated=s.at("Event-Timestamp"),expires=s.at("Expires-At");
        string binding=v2 && s.at("Auth-Status")=="revoked"?"certificate_revoked":"unverified_auth";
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
    void resetCapture() {
        forget();
#ifdef __linux__
        if(watch)*watch=SessionWatch{};
#endif
    }
    void configure(const string& file,const string& issuer,const PilotOptions& pilot) {
        pilot.validate(file,issuer);
        if(file.empty() && issuer.empty())return;
#ifdef __linux__
        source.configure(file,issuer);
        readback.configure(pilot);
        if(pilot.watch)watch=std::make_unique<SessionWatch>();
        configured=true;
#else
        throw Error("Live RADIUS review requires Linux.");
#endif
    }
    bool enabled() const {return configured;}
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
        if(!enabled() || device.empty()) {forget();return result;}
        auto data=source.read(now,cfg.at("site"),device,"censorate.radius.v1",[&](const Json& doc,uint64_t when) {
            shape(doc,{"schema","sequence","issued","site","interface","NAS-Identifier","sessions"});
            Json rows=Json::array();
            std::map<string, unsigned> fingerprints;
            for(const auto& s:doc.at("sessions")) {
                rows.push_back(normalize(s,cfg,when,doc.at("schema")=="censorate.radius.v2"));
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
            return rows;
        },"censorate.radius.v2");
        result.update(data);
        readback.attach(result,cfg.at("site"),device,now);
        if(watch)watch->sample(result,cfg);
        if(result.at("status")=="ready") {
            const uint64_t next=result.at("sequence");
            changesSince(result.at("sessions"),cfg,result,next,result.at("nas"),now);
            sequence=next;
        } else forget();
        return result;
    }
#endif
};
} // namespace app

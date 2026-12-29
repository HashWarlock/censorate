#pragma once
// Shared by the native graph and the FTLC WASI worker. No I/O or controller API.
#include <nlohmann/json.hpp>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>
#include <cstdint>

namespace nac {
using Json=nlohmann::json;
using std::string;
using std::to_string;
constexpr size_t max_file=256*1024;
constexpr uint64_t lifetime=300000000; // five minutes in capture time

inline void require(bool ok,const char* message="Invalid NAC workspace.") {
    if(!ok) throw std::runtime_error(message);
}
inline void shape(const Json& obj,std::initializer_list<const char*> fields) {
    require(obj.is_object() && obj.size()==fields.size());
    for(const char* key:fields) require(obj.contains(key));
}
inline bool label(const string& s) {
    return !s.empty() && s.size()<=48 && s.front()!=' ' && s.back()!=' ' &&
        s.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 _.-")==string::npos;
}
inline bool mac(const string& s) {
    if(s.size()!=17 || s=="00:00:00:00:00:00" || string("02468ace").find(s[1])==string::npos) return false;
    for(size_t i=0;i<17;++i)
        if(i%3==2 ? s[i]!=':' : string("0123456789abcdef").find(s[i])==string::npos) return false;
    return true;
}
inline bool hex64(const string& s) {
    return s.size()==64 && s.find_first_not_of("0123456789abcdef")==string::npos &&
           s.find_first_not_of('0')!=string::npos;
}
inline Json empty() {
    return {{"schema","censorate.nac.v1"},{"site","Lab"},{"version",1u},
            {"assets",Json::array()},{"rules",Json::array()}};
}
inline void validate(const Json& cfg) {
    shape(cfg,{"schema","site","version","assets","rules"});
    require(cfg.at("schema")=="censorate.nac.v1" && label(cfg.at("site")));
    const auto& version=cfg.at("version");
    require(version.is_number_unsigned() && version>0 && version<=1000000000u);
    const auto& assets=cfg.at("assets");
    const auto& rules=cfg.at("rules");
    require(assets.is_array() && assets.size()<=512 && rules.is_array() && rules.size()<=64,
            "Limit the registry to 512 assets and 64 rules.");
    std::set<string> ids;
    for(const auto& a:assets) {
        if(a.contains("fingerprint")) {
            shape(a,{"id","name","site","owner","group","mac","retired","fingerprint"});
            require(hex64(a.at("fingerprint")),"Use the SHA-256 fingerprint of the enrolled device certificate.");
        } else shape(a,{"id","name","site","owner","group","mac","retired"});
        string id=a.at("id");
        require(id.size()==32 && id.find_first_not_of("0123456789abcdef")==string::npos && ids.insert(id).second,
                "Expected distinct, stable asset IDs.");
        for(auto key:{"name","site","owner","group"}) require(label(a.at(key)),"Use 1–48 letters, digits, spaces, dots, underscores or hyphens.");
        require(mac(a.at("mac")),"Enter a unicast MAC such as 02:00:00:00:00:0a.");
        require(a.at("retired").is_boolean());
    }
    for(const auto& r:rules) {
        shape(r,{"site","group","proof","service","role"});
        for(auto key:{"site","group","service","role"}) require(label(r.at(key)),"Use 1–48 letters, digits, spaces, dots, underscores or hyphens.");
        require(r.at("proof")=="certificate" || r.at("proof")=="managed","Choose a supported proof.");
    }
    require(cfg.dump().size()<max_file,"Registry too large.");
}

// The projection contains only fields needed to reproduce the decision. No
// free-form labels, addresses, credentials, payloads, file names or wall clock.
inline Json decide(const Json& inputs) {
    shape(inputs,{"identity","proof","matches","required"});
    const string identity=inputs.at("identity"),proof=inputs.at("proof");
    const auto& matches=inputs.at("matches");
    const auto& required=inputs.at("required");
    require(matches.is_number_unsigned() && matches<=64);
    require(identity=="candidate" || matches==0);
    require(matches==1?(required=="certificate" || required=="managed"):required.is_null());
    require(proof=="none" || proof=="expired" || proof=="conflict" || proof=="certificate" || proof=="managed");
    string result="review",reason;
    if(identity=="conflict") reason="conflicting_evidence";
    else if(identity=="stale") reason="stale_observation";
    else if(identity=="unknown") reason="unknown_device";
    else if(identity=="retired") reason="retired_asset";
    else {
        require(identity=="candidate");
        if(proof=="none") reason="session_required";
        else if(proof=="expired") reason="expired_session";
        else if(proof=="conflict") reason="session_mismatch";
        else if(matches==0) { result="unchanged";reason="no_matching_rule"; }
        else if(matches>1) reason="conflicting_rules";
        else if(required=="managed" && proof!="managed") reason="insufficient_proof";
        else { result="propose";reason="simulated_match"; }
    }
    return {{"result",result},{"reason",reason}};
}

inline Json review(const Json& doc) {
    shape(doc,{"schema","mode","captureId","firstFrame","lastFrame","version","source","inputs","decision"});
    require(doc.at("schema")=="censorate.decision.v1" && doc.at("mode")=="simulation");
    const string id=doc.at("captureId");
    require(id.size()==32 && id.find_first_not_of("0123456789abcdef")==string::npos);
    require(doc.at("source")=="replay" || doc.at("source")=="live");
    for(auto k:{"firstFrame","lastFrame","version"})
        require(doc.at(k).is_number_unsigned() && doc.at(k)>0 && doc.at(k)<=4294967295u);
    require(doc.at("firstFrame")<=doc.at("lastFrame") && doc.at("version")<=1000000000u);
    require(decide(doc.at("inputs"))==doc.at("decision"),"Decision disagrees with the supplied facts.");
    return {{"reported",true},{"simulationOnly",true},{"enforced",false},{"report",doc}};
}

struct Lookup {
    string sender;
    unsigned query,reply;
    uint64_t sent;
};
struct Device {
    string id,segment,mac,address;
    unsigned first=0,last=0,frames=0,source=1;
    uint64_t start=0,seen=0;
    bool mismatch=false,untimed=false;
    std::set<string> signals;
    std::map<string,unsigned> addresses;
};
class Inventory {
    std::map<string,Device> devices;
    // Keep only short-lived query references. No DNS names or packet text.
    std::map<unsigned,Lookup> queries;
    std::map<string,std::vector<Lookup>> failures;
    uint64_t now=0;
    unsigned discontinuity=0,omitted=0;
public:
    void observe(unsigned frame,uint64_t us,const Json& obs,const string& op,bool untimed=false,unsigned related=0) {
        if(untimed || us<now) {
            discontinuity=frame;
            queries.clear();
            failures.clear();
        }
        now=us;
        if(obs.is_null()) return;
        string sender=obs.at("mac"),segment=obs.at("segment");
        if(!mac(sender)) return;
        unsigned source=obs.value("source",1u);
        string key=to_string(source)+"."+segment+"."+sender;
        if(devices.size()>=1024 && !devices.contains(key)) {++omitted;return;}
        if(!untimed && !obs.at("mismatch").get<bool>()) {
            if(op=="DNS_A" || op=="DNS_AAAA") {
                if(queries.size()>=4096) queries.erase(queries.begin());
                queries[frame]={key,frame,0,us};
            } else if(op=="DNS_NX" && related) {
                auto it=queries.find(related);
                if(it!=queries.end()) {
                    Lookup hit=it->second;
                    queries.erase(it);
                    if(hit.sender.starts_with(to_string(source)+"."+segment+".") && hit.sender!=key &&
                       us>=hit.sent && us-hit.sent<=10000000) {
                        hit.reply=frame;
                        auto& recent=failures[hit.sender];
                        if(recent.size()==16) recent.erase(recent.begin());
                        recent.push_back(hit);
                    }
                }
            }
        }
        auto& d=devices[key];
        if(!d.frames) {
            d.first=frame;
            d.start=us;
            d.id="device:"+to_string(frame);
            d.source=source;
            d.mac=sender;
            d.segment=segment;
        }
        ++d.frames;
        d.last=frame;
        d.seen=us;
        d.untimed=untimed;
        d.mismatch|=obs.at("mismatch").get<bool>();
        string ip=obs.at("address");
        if(!ip.empty()) {
            d.address=ip;
            if(d.addresses.size()==8 && !d.addresses.contains(ip)) {
                auto first=d.addresses.begin();
                for(auto it=first;it!=d.addresses.end();++it) if(it->second<first->second) first=it;
                d.addresses.erase(first);
            }
            d.addresses[ip]=frame;
        }
        if(op.starts_with("ARP_"))d.signals.insert("ARP");
        if(op.starts_with("DHCP_"))d.signals.insert("DHCP");
        if(!ip.empty() && !op.starts_with("ARP_"))d.signals.insert(ip[0]=='['?"IPv6":"IPv4");
    }

    Json evaluate(const Json& cfg,const Json& session=Json::object(),uint64_t idleUs=0) const {
        validate(cfg);
        if(!session.empty()) {
            shape(session,{"device","asset","proof","current"});
            require(label(session.at("current")),"Enter a current role for this test session.");
            require(session.at("device").is_string() && session.at("asset").is_string());
        }
        std::map<string,std::vector<const Json*>> registered;
        std::map<string,unsigned> active;
        for(auto& a:cfg.at("assets")) if(a.at("site")==cfg.at("site")) registered[a.at("mac")].push_back(&a);
        auto stale=[&](const Device& d){
            return d.untimed || d.first<discontinuity || now<d.seen || now-d.seen+idleUs>=lifetime;
        };
        for(auto& [_,d]:devices) if(!stale(d)) ++active[d.mac];
        Json rows=Json::array();
        bool scoped=false;
        for(auto& [senderKey,d]:devices) {
            unsigned claims=0;
            const Json* asset=nullptr;
            auto& registered_here=registered[d.mac];
            for(auto a:registered_here) if(!a->at("retired").get<bool>()) {asset=a;++claims;}
            string identity="unknown";
            if(stale(d)) identity="stale";
            else if(d.mismatch || claims>1 || active[d.mac]>1 || omitted) identity="conflict";
            else if(asset) identity="candidate";
            else if(!registered_here.empty()) identity="retired";
            const bool simulate=!session.empty() && session.at("device")==d.id;
            string proof="none";
            if(simulate) {
                scoped=true;
                proof=session.at("proof");
                if(proof!="none" && (!asset || session.at("asset")!=asset->at("id"))) proof="conflict";
            }
            const Json* rule=nullptr;
            unsigned matches=0;
            if(identity=="candidate") {
                for(const auto& r:cfg.at("rules")) {
                    if(r.at("site")==cfg.at("site") && r.at("group")==asset->at("group")) {
                        ++matches;
                        rule=&r;
                    }
                }
            }
            Json inputs={{"identity",identity},{"proof",proof},{"matches",matches},
                         {"required",matches==1?rule->at("proof"):Json(nullptr)}};
            auto decision=decide(inputs);
            Json row={{"id",d.id},{"source",d.source},{"mac",d.mac},{"segment",d.segment},{"address",d.address},
                      {"addresses",d.addresses},{"signals",d.signals},{"frames",d.frames},{"firstFrame",d.first},
                      {"lastFrame",d.last},{"firstUs",d.start},{"lastUs",d.seen},{"identity",identity},
                      {"claims",claims},{"mismatch",d.mismatch},{"inputs",inputs},{"decision",decision},
                      {"asset",claims==1?asset->at("id"):Json(nullptr)},
                      {"current",simulate?session.at("current"):Json(nullptr)},
                      {"rule",matches==1?*rule:Json(nullptr)},
                      {"proposed",decision.at("result")=="propose"?rule->at("role"):Json(nullptr)}};
            if(auto hits=failures.find(senderKey);hits!=failures.end()) {
                Json pairs=Json::array();
                for(const auto& hit:hits->second)
                    if(now-hit.sent+idleUs<=60000000)
                        pairs.push_back({{"query",hit.query},{"response",hit.reply},{"sentUs",hit.sent}});
                if(pairs.size()>=5)
                    row["alert"]={{"kind","dns_nxdomain_burst"},{"minimum",5},{"windowSeconds",60},{"pairs",std::move(pairs)}};
            }
            rows.push_back(std::move(row));
        }
        require(session.empty() || scoped,"Device has left this observation window.");
        return {{"simulationOnly",true},{"enforced",false},{"site",cfg.at("site")},{"version",cfg.at("version")},
                {"omittedFrames",omitted},{"items",std::move(rows)}};
    }
};
} // namespace nac

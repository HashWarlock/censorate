#pragma once
// One pure join for the native host and the offline WASI worker. A supplied
// process verdict is a claim, never identity evidence or an access decision.
#include "nac.hpp"
#include <array>

namespace nac::endpoint {
constexpr uint64_t skewUs=250000, alertUs=30000000, lifetimeUs=60000000;
constexpr size_t maxRows=128;
inline uint64_t timeUs(const Json& value) {
    require(value.is_number_unsigned() && value>0 && value<=9007199254740991ull);
    return value.get<uint64_t>();
}
inline uint64_t distance(uint64_t a,uint64_t b) {return a>b?a-b:b-a;}
inline bool socketName(const string& text) {
    // V1 uses canonical decimal IPv4 and port. No resolution or coercion.
    size_t pos=0;
    for(unsigned i=0;i<5;++i) {
        auto start=pos;
        unsigned n=0;
        while(pos<text.size() && text[pos]>='0' && text[pos]<='9'){
            n=n*10+unsigned(text[pos++]-'0');
            if(n>(i==4?65535u:255u))return false;
        }
        if(start==pos || (pos-start>1 && text[start]=='0'))return false;
        if(i==4)return n && pos==text.size();
        if(pos==text.size() || text[pos++]!=(i==3?':':'.'))return false;
    }
    return false;
}
inline bool segment(const string& value) {
    if(value=="untagged")return true;
    if(value.empty() || value.size()>4 || value[0]=='0')return false;
    unsigned n=0;
    for(char c:value){if(c<'0' || c>'9')return false;n=n*10+c-'0';}
    return n<=4094;
}
inline void validateBatch(const Json& doc) {
    shape(doc,{"schema","source","site","connections","detections"});
    require(doc.at("schema")=="censorate.endpoint.v1" && label(doc.at("source")) && label(doc.at("site")));
    std::set<string> ids;
    for(auto kind:{"connections","detections"}){
        const auto& rows=doc.at(kind);
        require(rows.is_array() && rows.size()<=maxRows);
        for(const auto& e:rows){
            for(auto k:{"id","instance","process"})require(label(e.at(k)));
            require(ids.insert(e.at("id")).second && mac(e.at("mac")) && segment(e.at("segment")));
            timeUs(e.at("us"));
            if(e.contains("verdict")){
                require(string(kind)=="detections");
                shape(e,{"id","us","mac","segment","process","instance","verdict"});
                require(e.at("verdict")=="malicious" || e.at("verdict")=="suspicious" || e.at("verdict")=="benign");
            }else{
                require(string(kind)=="connections");
                shape(e,{"id","us","mac","segment","process","instance","transport","local","remote"});
                require(e.at("transport")=="TCP" && socketName(e.at("local")) && socketName(e.at("remote")));
            }
        }
    }
    require(!doc.at("connections").empty());
}
inline Json parse(const string& raw) {
    try {
        require(!raw.empty() && raw.size()<=max_file && raw.find('\0')==string::npos);
        std::vector<std::set<string>> stack;
        auto doc=Json::parse(raw,[&](int depth,Json::parse_event_t type,Json& value){
            require(depth<6);
            if(type==Json::parse_event_t::object_start)stack.emplace_back();
            if(type==Json::parse_event_t::key)require(stack.back().insert(value.get<string>()).second);
            if(type==Json::parse_event_t::object_end)stack.pop_back();
            return true;
        });
        return doc;
    }catch(const std::exception&){throw std::runtime_error("Invalid endpoint JSON, duplicate key or oversized input.");}
}
inline Json batch(const string& raw) {
    auto doc=parse(raw);
    try{validateBatch(doc);}
    catch(const std::exception&){throw std::runtime_error("Invalid censorate.endpoint.v1 telemetry. Check fields, IDs, timestamps and limits.");}
    return doc;
}

// Only SYNs are candidates. Keep the address ownership history as a veto
// even when a later observation has superseded the last displayed address.
struct Syn {
    unsigned frame,flow;
    uint64_t us;
    string mac,segment,local,remote;
    unsigned source;
};
class Correlator {
    std::map<std::array<string,3>,std::vector<Syn>> starts;
    std::map<string,string> owners;
    uint64_t last=0;
    bool uncertain=false;
    static bool sameInstance(const Json& a,const Json& b) {
        return a.at("mac")==b.at("mac") && a.at("instance")==b.at("instance");
    }
public:
    void observe(unsigned frame,uint64_t us,const Json& obs,const string& op,bool untimed,
                 unsigned flow,const string& src,const string& dst) {
        if(untimed || !us || last>us)uncertain=true;
        last=us;
        if(obs.is_null())return;
        const string address=obs.at("address"),seg=obs.at("segment"),sender=obs.at("mac");
        if(!address.empty()){
            auto& owner=owners.try_emplace(seg+" "+address,sender).first->second;
            if(owner!=sender || obs.at("mismatch")==true)owner.clear();
        }
        if(op=="TCP_SYN" && flow && !address.empty() && src.starts_with(address+":"))
            starts[{seg,src,dst}].push_back({frame,flow,us,sender,seg,src,dst,obs.value("source",1u)});
    }
    Json review(const Json& doc,const Json& inventory,uint64_t liveNow=0,bool loss=false,bool unknownLoss=false) const {
        const auto& rows=doc.at("connections");
        Json items=Json::array();
        // Count competing claims across the entire batch before pagination.
        struct Match {const Syn* first=nullptr; unsigned count=0;};
        std::vector<Match> hits(rows.size());
        std::map<unsigned,unsigned> claims;
        for(size_t i=0;i<rows.size();++i){
            const auto& c=rows.at(i);
            auto range=starts.find({c.at("segment"),c.at("local"),c.at("remote")});
            if(range==starts.end())continue;
            const auto us=timeUs(c.at("us"));
            for(const auto& syn:range->second){
                if(distance(syn.us,us)>skewUs)continue;
                ++claims[syn.frame];
                if(c.at("mac")!=syn.mac)continue;
                hits[i].first=&syn;
                ++hits[i].count;
            }
        }
        unsigned reviews=0;
        for(size_t i=0;i<rows.size();++i){
            const auto& c=rows.at(i);
            const auto& candidates=hits[i];
            Json item={{"connection",c.at("id")},{"instance",c.at("instance")},{"process",c.at("process")},
                {"local",c.at("local")},{"remote",c.at("remote")},{"mac",c.at("mac")},{"segment",c.at("segment")},
                {"connectionUs",c.at("us")},{"packetMatches",candidates.count},{"verdict",nullptr},
                {"frame",nullptr},{"flow",nullptr},{"device",nullptr},{"detection",nullptr}};
            auto reason=[&]() -> string {
                if(doc.at("site")!=inventory.at("site"))return "site_mismatch";
                if(loss)return "coverage_incomplete";
                if(uncertain)return "clock_uncertain";
                if(!candidates.count)return "no_packet";
                const auto& p=*candidates.first;
                if(candidates.count!=1 || claims.at(p.frame)!=1)return "ambiguous_socket";
                const auto now=liveNow?liveNow:last;
                if(now<p.us || now-p.us>lifetimeUs || (liveNow && timeUs(c.at("us"))>now))return "stale_connection";
                if(p.source!=1 || owners.at(p.segment+" "+p.local.substr(0,p.local.find(':')))!=p.mac)
                    return "address_conflict";
                const Json* device=nullptr;
                for(const auto& row:inventory.at("items"))
                    if(row.at("mac")==p.mac && row.at("segment")==p.segment && row.at("source")==p.source)device=&row;
                if(!device || device->at("identity")!="candidate")return "registration_required";
                item["device"]=device->at("id");
                item["asset"]=device->at("asset");
                item["frame"]=p.frame;
                item["flow"]="flow:"+to_string(p.flow);
                item["packetUs"]=p.us;
                item["deltaUs"]=distance(p.us,timeUs(c.at("us")));
                for(const auto& other:rows)if(sameInstance(c,other) &&
                   (c.at("process")!=other.at("process") || c.at("segment")!=other.at("segment")))
                    return "instance_conflict";
                const Json* alert=nullptr;
                for(const auto& e:doc.at("detections")){
                    if(!sameInstance(c,e))continue;
                    if(c.at("process")!=e.at("process") || c.at("segment")!=e.at("segment"))return "instance_conflict";
                    if(alert)return "ambiguous_verdict";
                    alert=&e;
                }
                if(!alert)return "no_verdict";
                auto when=timeUs(alert->at("us"));
                if(distance(when,timeUs(c.at("us")))>alertUs || (liveNow && when>now) ||
                   (when<now && now-when>lifetimeUs))return "stale_verdict";
                item["detection"]=alert->at("id");
                item["detectionUs"]=when;
                item["verdict"]=alert->at("verdict");
                if(alert->at("verdict")!="malicious")return "reported_"+alert->at("verdict").get<string>();
                ++reviews;
                return "review_quarantine";
            };
            item["reason"]=reason();
            items.push_back(std::move(item));
        }
        return {{"schema","censorate.correlation.v1"},{"source",doc.at("source")},{"site",doc.at("site")},
                {"sourceVerified",false},{"identityVerified",false},{"enforced",false},{"reviewCount",reviews},
                {"lossCountersUnknown",unknownLoss},{"freshnessUs",lifetimeUs},{"skewUs",skewUs},{"alertWindowUs",alertUs},{"items",std::move(items)}};
    }
};
}

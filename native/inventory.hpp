#pragma once
#include "signed_feed.hpp"
#ifdef __linux__
#include <chrono>

// Source-local exports. The packet host consumes public pins only and never
// writes these observations to the operator registry or session evidence.
namespace app::inventory {
using nac::require;
using nac::shape;
constexpr auto assetsSchema="censorate.inventory.v1";
constexpr auto postureSchema="censorate.posture.v1";
inline uint64_t now() {
    return std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
}
inline void validate(const Json& doc,bool posture) {
    shape(doc,{"schema","site","source","issued","expires","sequence","assets"});
    require(doc.at("schema")==(posture?postureSchema:assetsSchema) &&
            nac::label(doc.at("site")) && nac::label(doc.at("source")));
    const auto at=SignedFeed::num(doc.at("issued")),until=SignedFeed::num(doc.at("expires"));
    require(until>at && until-at<=(posture?3600u:86400u));
    SignedFeed::num(doc.at("sequence"),9007199254740991ull);
    const auto& rows=doc.at("assets");
    require(rows.is_array() && rows.size()<=512);
    std::set<string> ids,macs;
    for(const auto& row:rows) {
        if(posture) {
            shape(row,{"id","mac","management","compliance"});
            const auto& state=row.at("management");
            const auto& status=row.at("compliance");
            require(state=="managed" || state=="unmanaged" || state=="unknown");
            require(status=="unknown" || (state=="managed" && (status=="compliant" || status=="noncompliant")));
        } else {
            shape(row,{"id","mac","lifecycle"});
            require(row.at("lifecycle")=="active" || row.at("lifecycle")=="retired");
        }
        const string id=row.at("id"),mac=row.at("mac");
        require(id.size()==32 && id.find_first_not_of("0123456789abcdef")==string::npos &&
                nac::mac(mac) && ids.insert(id).second && macs.insert(mac).second);
    }
}

// Each pin has an independent sequence. Only the same signed bytes may
// repeat at a sequence. No failed read can return previously accepted rows.
class Feed {
    SignedFeed verifier;
    string path,label,last;
    uint64_t sequence=0,issued=0;
public:
    void configure(const string& file,const Json& pin,std::set<string>& keys) {
        shape(pin,{"source","issuer"});
        const string key=pin.at("issuer");
        label=pin.at("source");
        require(nac::label(label) && keys.insert(key).second);
        verifier.configure(file,key);
        path=file;
    }
    Json read(const string& site,bool posture,uint64_t at,Json& rows) {
        Json info={{"source",label},{"status","unavailable"}};
        try {
            const auto bytes=ConfigFile(path).bytes(true);
            info["status"]="invalid_signature";
            auto doc=verifier.previousDocument(bytes);
            info["status"]="invalid_feed";
            validate(doc,posture);
            if(doc.at("site")!=site || doc.at("source")!=label) {
                info["status"]="wrong_scope";return info;
            }
            const uint64_t next=doc.at("sequence"),stamp=doc.at("issued");
            const auto signature=bytes.substr(0,128);
            if(next<sequence || stamp<issued || (next==sequence && signature!=last)){
                info["status"]="rollback";return info;
            }
            if(stamp>at){info["status"]="future";return info;}
            // An expired later snapshot still supersedes an earlier claim.
            last=signature;sequence=next;issued=stamp;
            for(auto k:{"issued","expires","sequence"})info[k]=doc.at(k);
            if(doc.at("expires")<=at){info["status"]="expired";return info;}
            info["status"]="ready";
            rows=std::move(doc["assets"]);
        } catch(const std::exception&) {}
        return info;
    }
};

struct Index {
    std::map<string,const Json*> ids;
    std::map<string,string> macs;
    std::set<string> duplicates;
    void add(const Json& row) {
        const string mac=row.at("mac");
        ids.emplace(row.at("id"),&row);
        if(!macs.emplace(mac,row.at("id")).second)duplicates.insert(mac);
    }
    const Json* find(const string& id) const {
        const auto it=ids.find(id);
        return it==ids.end()?nullptr:it->second;
    }
    bool conflicts(const string& id,const string& mac) const {
        const auto it=macs.find(mac);
        return duplicates.contains(mac) || (it!=macs.end() && it->second!=id) ||
               (find(id) && find(id)->at("mac")!=mac);
    }
};

class Review {
    Feed assets,posture;
    string site;
    uint64_t clock=0;
public:
    bool enabled() const {return !site.empty();}
    void configure(const InventoryOptions& options,const string& registry,std::set<string> keys) {
        if(!options.enabled())return;
        try {
            const std::set<string> paths={registry,options.trust,options.inventory,options.posture};
            require(paths.size()==4 && !paths.contains(""));
            auto pins=SignedFeed::parse(ConfigFile(options.trust).bytes(true));
            shape(pins,{"schema","site","inventory","posture"});
            require(pins.at("schema")=="censorate.inventory-trust.v1" && nac::label(pins.at("site")));
            site=pins.at("site");
            assets.configure(options.inventory,pins.at("inventory"),keys);
            posture.configure(options.posture,pins.at("posture"),keys);
        }catch(const std::exception&){
            throw Error("Use --inventory, --posture and --inventory-trust with a private registry and independent issuers.");
        }
    }
    Json read(const Json& registry) {
        if(!enabled())throw Error("Select inventory and posture sources at startup.");
        if(registry.at("site")!=site)throw Error("Inventory site differs from the selected registry.");
        const auto at=now();
        if(at<clock)throw Error("Inventory clock moved backwards.");
        clock=at;
        Json inventoryRows=Json::array(),postureRows=Json::array();
        const auto a=assets.read(site,false,at,inventoryRows);
        const auto p=posture.read(site,true,at,postureRows);
        Index local,external,management;
        std::set<string> ids;
        // Registrations from another site never become a candidate here.
        for(const auto& row:registry.at("assets"))
            if(row.at("site")==site)local.add(row);
        for(const auto& row:inventoryRows)external.add(row);
        for(const auto& row:postureRows)management.add(row);
        for(const auto* index:{&local,&external,&management})
            for(const auto& [id,_]:index->ids)ids.insert(id);
        Json items=Json::array();
        for(const auto& id:ids){
            const auto *m=local.find(id),*i=external.find(id),*d=management.find(id);
            const string mac=(m?m:i?i:d)->at("mac");
            const bool conflict=local.conflicts(id,mac) || external.conflicts(id,mac) || management.conflicts(id,mac);
            const bool retired=m && m->at("retired")==true;
            const bool mismatch=m && i && retired!=(i->at("lifecycle")=="retired");
            string binding;
            if(conflict)binding="binding_conflict";
            else if(!m)binding="unregistered";
            else if(mismatch)binding="lifecycle_conflict";
            else if(retired)binding="retired";
            else if(!i)binding="inventory_missing";
            else binding="matched";
            const bool report=binding=="matched" && d;
            items.push_back({{"asset",id},{"binding",binding},
                {"manual",m?(retired?"retired":"active"):"missing"},
                {"inventory",i?i->at("lifecycle"):Json("missing")},
                {"postureReported",d!=nullptr},
                {"management",report?d->at("management"):Json("unknown")},
                {"compliance",report?d->at("compliance"):Json("unknown")}});
        }
        return {{"schema","censorate.inventory-review.v1"},{"site",site},{"version",registry.at("version")},
                {"checked",at},{"identityVerified",false},{"enforced",false},
                {"sources",{{"inventory",a},{"posture",p}}},{"items",std::move(items)}};
    }
};
} // namespace app::inventory
#endif

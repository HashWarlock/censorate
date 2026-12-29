#pragma once
#include "nac.hpp"

// Shared by the WASI viewer and native MCP. Only the Linux launcher's
// authenticated source supplies live records. No simulation input is read.
namespace nac {
inline Json compare(const Json& cfg,const Json& inventory,const Json& feed) {
    Json out=feed;
    out.erase("sessions");
    out["enforced"]=false;
    out["version"]=cfg.at("version");
    out["site"]=cfg.at("site");
    out["items"]=Json::array();
    const bool lab=feed.at("mode")=="training";
    require(lab || feed.at("mode")=="radius");
    const string health=feed.at("status");
    if(health!="ready") return out;
    const auto& sessions=feed.at("sessions");
    const auto& devices=inventory.at("items");
    const uint64_t now=feed.at("now");
    std::map<string,unsigned> ids,ports,macs,bindings;
    std::set<string> present;
    for(const auto& s:sessions) {
        ++ids[s.at("id")];
        present.insert(s.at("mac"));
        if(s.at("state")=="active" && s.at("expires").get<uint64_t>()>now) {
            ++ports[s.at("port")];++macs[s.at("mac")];
            if(!s.at("asset").is_null()) ++bindings[s.at("asset")];
        }
    }
    for(const auto& s:sessions) {
        Json row={{"session",s.at("id")},{"port",s.at("port")},{"segment",s.at("segment")},
                  {"current",s.at("role")},{"expires",s.at("expires")},{"updated",s.at("updated")},
                  {"start",s.at("start")},{"asset",s.at("asset")},{"managed",s.at("managed")},
                  {"proposed",nullptr},{"device",nullptr},{"frame",nullptr},{"verified",false},
                  {"comparison","review"},{"reason",nullptr}};
        auto reason=[&]()->string {
            if(ids[s.at("id")]!=1) return "duplicate_session";
            if(s.at("state")!="active") return "session_stopped";
            if(s.at("expires").get<uint64_t>()<=now) return "session_expired";
            if(now-s.at("updated").get<uint64_t>()>=90) return "session_stale";
            if(ports[s.at("port")]!=1 || macs[s.at("mac")]!=1 ||
                (!s.at("asset").is_null() && bindings[s.at("asset")]!=1)) return "session_conflict";
            if(s.at("binding")!="matched") return s.at("binding");
            const Json* d=nullptr;
            bool other=false;
            for(const auto& item:devices) if(item.at("mac")==s.at("mac")) {
                if(item.at("segment")==s.at("segment")) d=&item;
                else other=true;
            }
            if(!d) return other?"segment_mismatch":"no_observation";
            row["device"]=d->at("id");
            row["frame"]=d->at("lastFrame");
            uint64_t seen=d->at("lastUs").get<uint64_t>()/1000000;
            row["lastSeen"]=seen;
            if(d->at("identity")=="stale" || seen>now || now-seen>=90) return "packet_stale";
            if(seen<s.at("start").get<uint64_t>()) return "before_session";
            if(d->at("identity")!="candidate" || d->at("asset")!=s.at("asset")) return "observation_conflict";
            if(feed.at("coverage").at("loss")==true) return "packet_loss";
            row["verified"]=!lab;
            if(!lab && s.contains("roleChange"))row["roleChange"]=s.at("roleChange");
            const auto& rule=d->at("rule");
            if(rule.is_null()) return d->at("inputs").at("matches")==0?"no_matching_rule":"conflicting_rules";
            row["service"]=rule.at("service");
            row["required"]=rule.at("proof");
            if(rule.at("proof")=="managed" && !s.at("managed").get<bool>())return "management_required";
            row["proposed"]=rule.at("role");
            const bool same=s.at("role")==rule.at("role");
            row["comparison"]=same?"agree":"differ";
            return same?"role_matches":"role_differs";
        };
        row["reason"]=reason();
        out["items"].push_back(std::move(row));
    }
    for(const auto& d:devices) if(!present.contains(d.at("mac"))) {
        out["items"].push_back({{"device",d.at("id")},{"asset",d.at("asset")},{"frame",d.at("lastFrame")},
            {"verified",false},{"session",nullptr},{"current",nullptr},{"proposed",nullptr},
            {"comparison","review"},{"reason","no_session"},{"segment",d.at("segment")}});
    }
    return out;
}
} // namespace nac

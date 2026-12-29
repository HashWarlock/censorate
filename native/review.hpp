#pragma once
#include "nac.hpp"

// Shared by the WASI viewer and native MCP. Only the Linux launcher's
// authenticated source supplies live records. No simulation input is read.
namespace nac {
// Check a reported attachment and role. A match alone never verifies identity.
inline string readbackReason(const Json& summary,const Json& observed,const Json& s,
                             size_t* bound=nullptr,Json* role=nullptr) {
    const Json* found=nullptr;
    for(const auto& candidate:observed) {
        if(candidate.at("id")!=s.at("id") && candidate.at("port")!=s.at("port") &&
           candidate.at("mac")!=s.at("mac"))continue;
        if(found)return "switch_conflict";
        found=&candidate;
    }
    if(!found)return "switch_missing";
    for(auto key:{"id","port","mac","segment","start"})
        if(found->at(key)!=s.at(key))return "attachment_mismatch";
    if(bound)++*bound;
    if(summary.at("issued")<s.at("updated"))return "before_accounting";
    if(found->at("role").is_null())return "unmapped_role";
    if(role)*role=found->at("role");
    if(found->at("role")!=s.at("role"))return "role_mismatch";
    return "role_confirmed";
}

// Reconcile the effective switch role only after the existing identity checks.
// The identity verdict and the local policy are distinct from the switch state.
inline void reconcile(Json& out,const Json& feed) {
    auto& summary=out.at("pilot");
    const auto& signedRows=feed.at("sessions");
    const bool available=summary.at("readback")=="ready";
    const Json empty=Json::array();
    const auto& observed=available?feed.at("readback").at("sessions"):empty;
    size_t matched=0,drift=0;
    size_t bound=0; // Verified RADIUS ids and matched switch rows are both unique.
    for(size_t i=0;i<signedRows.size();++i) {
        const auto& s=signedRows[i];
        auto& row=out.at("items")[i];
        Json check={{"role",nullptr},{"status","review"}};
        auto reason=[&]()->string {
            if(!available)return summary.at("readback");
            if(!row.at("verified").get<bool>())return "identity_unverified";
            auto match=readbackReason(summary,observed,s,&bound,&check["role"]);
            if(match!="role_confirmed")return match;
            if(row.at("proposed").is_null())return "policy_unresolved";
            const auto& pair=feed.at("readback");
            if((s.at("role")!=pair.at("prior") && s.at("role")!=pair.at("requested")) ||
               row.at("proposed")!=pair.at("requested"))return "outside_profile";
            ++matched;
            if(row.at("comparison")=="differ")++drift;
            check["status"]="matched";
            return "role_confirmed";
        };
        check["reason"]=reason();
        if(check.at("status")!="matched" && !row.at("proposed").is_null()) {
            row["proposed"]=nullptr;
            row["comparison"]="review";
            row["reason"]="readback_required";
        }
        row["controller"]=std::move(check);
    }
    summary["matched"]=matched;
    summary["policyDifferences"]=drift;
    summary["sessions"]=signedRows.size();
    summary["unmatchedSwitch"]=available?Json(observed.size()-bound):Json(nullptr);
    if(matched && matched==signedRows.size() && matched==observed.size())
        summary["status"]=drift?"policy_drift":"aligned";
}
inline Json compare(const Json& cfg,const Json& inventory,const Json& feed) {
    Json out=feed;
    out.erase("sessions");
    out.erase("readback");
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
    if(!lab && feed.contains("pilot"))reconcile(out,feed);
    return out;
}
} // namespace nac

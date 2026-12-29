#pragma once
#include "signed_feed.hpp"

#ifdef __linux__
namespace app {
// A second, operator-pinned exporter reads effective switch state independently.
// Profile bytes and inventory are fixed for the process. Neither is executable.
class Readback {
    SignedFeed source;
    PilotOptions options;
    Json baseline;

public:
    void configure(const PilotOptions& pilot) {
        if(!pilot.enabled())return;
        source.configure(pilot.readback,pilot.issuer);
        options=pilot;
        baseline=controller_check(pilot.profile,pilot.target);
    }

    void attach(Json& feed,const Json& site,const string& device,uint64_t now) {
        if(!options.enabled())return;
        const auto& profile=baseline.at("profile");
        auto& summary=feed["pilot"];
        summary={{"schema","censorate.pilot.v1"},{"profile",profile.at("id")},{"revision",profile.at("revision")},
                 {"model",profile.at("target").at("model")},{"software",profile.at("target").at("software")},
                 {"compatibility",baseline.at("status")},{"issues",Json::array()},
                 {"status","review"},{"readback","unavailable"},{"hardwareVerified",false},{"enforced",false}};
        for(const auto& issue:baseline.at("issues"))
            summary["issues"].push_back({{"code",issue.at("code")},{"field",issue.at("field")}});
        if(baseline.at("status")!="compatible") {
            summary["readback"]="profile_blocked";
            return;
        }
        // Require a restart after local configuration changes. Never adopt new
        // mappings on refresh, even if both files were replaced together.
        try {
            const auto current=controller_check(options.profile,options.target);
            if(current.at("sha256")!=baseline.at("sha256") ||
               current.at("targetSha256")!=baseline.at("targetSha256")) {
                summary["compatibility"]="changed";
                summary["readback"]="profile_changed";
                return;
            }
        } catch(const std::exception&) {
            summary["compatibility"]="unavailable";
            summary["readback"]="profile_unavailable";
            return;
        }
        bool targetMatches=false;
        auto state=source.read(now,site,device,"censorate.readback.v1",[&](const Json& doc,uint64_t when) {
            auto rows=validateReadback(doc,when);
            targetMatches=doc.at("target")==profile.at("target") &&
                          doc.at("targetSha256")==baseline.at("targetSha256");
            return rows;
        });
        summary["readback"]=state.at("status");
        if(state.at("status")!="ready")return;
        summary["issued"]=state.at("issued");
        summary["sequence"]=state.at("sequence");
        if(!targetMatches) {summary["readback"]="target_mismatch";return;}
        if(feed.at("status")!="ready") {summary["readback"]="identity_unavailable";return;}
        if(state.at("nas")!=feed.at("nas")) {summary["readback"]="wrong_switch";return;}

        // Only normalized labels reach the comparison. Do not forward vendor
        // attributes, the source document, profile plans or credentials.
        const auto& target=baseline.at("target");
        for(auto& row:state.at("sessions")) {
            row["role"]=nullptr;
            for(const auto& [name,value]:profile.at("roles").items())
                if(value==row.at("roleValue"))row["role"]=name;
            row.erase("roleValue");
        }
        feed["readback"]={{"sessions",std::move(state.at("sessions"))},
                          {"prior",target.at("priorRole")},{"requested",target.at("requestedRole")}};
    }
};
} // namespace app
#endif

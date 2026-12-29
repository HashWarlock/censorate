#pragma once
#include "host.hpp"
#include "review.hpp"
#include <deque>

namespace app {
// Sample signed source facts, independent of packet and policy decisions.
// Never retain raw publications, certificate material or switch-only IDs.
// A later read always recomputes the current decision from live evidence.
class SessionWatch {
    struct Binding {
        string port,mac,vlan,blocked;
        uint64_t start;
    };
    static constexpr size_t maxBindings=512, maxEvents=32;
    std::map<string,Binding> bindings;
    Json previous=Json::object(),scope;
    std::deque<Json> events;
    string health;
    size_t discarded=0;
    uint64_t samples=0;
    bool full=false;

    static string state(const Json& s,uint64_t now) {
        if(s.at("state")=="stopped")return "session_stopped";
        if(s.at("expires")<=now)return "session_expired";
        if(now-s.at("updated").get<uint64_t>()>=90)return "session_stale";
        return s.at("binding");
    }
    static string effective(const Json& feed,const Json& s) {
        if(!feed.contains("readback"))return "";
        return nac::readbackReason(feed.at("pilot"),feed.at("readback").at("sessions"),s);
    }
public:
    void sample(Json& feed,const Json& cfg) {
        const auto now=feed.at("now").get<uint64_t>();
        auto site=Json::array({cfg.at("site"),feed.at("coverage").at("interface"),
                               feed.at("coverage").at("scope")});
        if(scope!=site) { *this=SessionWatch{};scope=site; }
        ++samples;
        auto drop=[&]{events.pop_front();++discarded;};
        while(!events.empty() && (events.front().at("at")>now || events.front().at("at").get<uint64_t>()+300<=now))drop();
        auto note=[&](const string& kind,const string& id="") {
            Json event={{"at",now},{"kind",kind}};
            if(!id.empty())event["session"]=id;
            if(feed.contains("sequence"))event["sequence"]=feed.at("sequence");
            if(feed.contains("pilot") && feed.at("pilot").contains("sequence"))
                event["readbackSequence"]=feed.at("pilot").at("sequence");
            if(events.size()==maxEvents)drop();
            events.push_back(std::move(event));
        };
        const auto& coverage=feed.at("coverage");
        string current=feed.at("status");
        if(current=="ready" && feed.contains("pilot") && feed.at("pilot").at("readback")!="ready")
            current="switch_"+feed.at("pilot").at("readback").get<string>();
        if(coverage.at("loss")==true)current="packet_loss";
        if(current!=health) {
            if(!health.empty() || current!="ready")note(current=="ready"?"feeds_recovered":current);
            health=current;
        }

        Json next=Json::object();
        if(feed.at("status")=="ready") {
            auto& rows=feed.at("sessions");
            std::map<string,size_t> ids;
            for(const auto& row:rows)++ids[row.at("id")];
            for(auto& s:rows) {
                const string id=s.at("id");
                const string key=Json::array({feed.at("nas"),id}).dump();
                const uint64_t start=s.at("start");
                const string binding=s.at("binding");
                const bool stopped=s.at("state")=="stopped";
                if(!bindings.contains(key) && bindings.size()>=maxBindings && !full) {
                    full=true;
                    note("watch_capacity");
                }
                // Sticky invalidations survive missing rows, bad signatures,
                // packet loss and interim updates. A later start is a new join.
                if(full) s["binding"]="watch_capacity";
                else {
                    auto it=bindings.find(key);
                    if(it==bindings.end() || it->second.start<start)
                        bindings[key]={s.at("port"),s.at("mac"),s.at("segment"),"",start};
                    auto& b=bindings.at(key);
                    if(start<b.start)s["binding"]="session_rollback";
                    else {
                        if(binding=="certificate_revoked")b.blocked=binding;
                        else if(b.blocked.empty()) {
                            if(stopped)b.blocked="session_stopped";
                            else if(ids[id]>1)b.blocked="duplicate_session";
                            else if(s.at("port")!=b.port || s.at("segment")!=b.vlan || s.at("mac")!=b.mac)
                                b.blocked="session_moved";
                        }
                        if(!b.blocked.empty())s["binding"]=b.blocked;
                    }
                }
                const string status=ids[id]>1?"duplicate_session":state(s,now);
                // Do not announce role confirmation for an unverified claim.
                const string sw=status=="matched"?effective(feed,s):"";
                if(next.contains(key))continue;
                if(!previous.contains(key))note(status=="matched"?"session_seen":status,id);
                else {
                    const auto& old=previous.at(key);
                    if(old.at("start")<start)note("new_session",id);
                    if(old.at("status")!=status)note(status=="matched"?"binding_matched":status,id);
                    if(old.at("start")==start && status=="matched" && old.at("status")=="matched") {
                        if(s.at("expires")>old.at("expires") && s.at("updated")>old.at("updated"))note("renewed",id);
                        if(s.at("role")!=old.at("role"))note("role_changed",id);
                        if(s.at("managed")!=old.at("managed"))note("posture_changed",id);
                    }
                }
                if(!sw.empty() && (previous.contains(key)?previous.at(key).at("switch")!=sw:sw!="role_confirmed"))
                    note(sw,id);
                next[key]={{"id",id},{"start",start},{"status",status},{"switch",sw},
                           {"role",s.at("role")},{"managed",s.at("managed")},{"expires",s.at("expires")},
                           {"updated",s.at("updated")}};
            }
            for(const auto& [key,old]:previous.items())if(!next.contains(key))note("session_absent",old.at("id"));
            if(full)for(auto& s:rows)s["binding"]="watch_capacity";
        }
        previous=std::move(next);
        feed["watch"]={{"intervalSeconds",1},{"samples",samples},{"discarded",discarded},
                       {"capacityReached",full},{"events",events}};
    }
};
} // namespace app

#pragma once
#include "incidents.hpp"
#include <deque>

namespace app {
// A retained case owns only a compact v1 redacted file and a small index.
// No retained case references source events, packet text or endpoints.
class FailureHistory {
    struct Case {
        string id, op, bytes;
        size_t frames;
        unsigned focus;
    };
    std::deque<Case> cases;
    const string capture;
    const Json& spec=snapshot_schema();
    const Json& limits=timeline::table().spec.at("retention");
    size_t bytes=0, evicted=0, unverified=0, oversize=0;

    IncidentIndex incidents;
public:
    Json incident_get(const string& id) const { return incidents.get(id); }
    explicit FailureHistory(string id):capture(std::move(id)),incidents(capture) {}
    Json incident_list() const { return incidents.list(); }
    // Only a contiguous native decode calls observe. Never import or
    // reinterpret a reported snapshot as a freshly observed failure.
    void observe(const auto& window) {
        const Json& focus=window.back()->data;
        const auto& rule=timeline::table().get(focus);
        incidents.clock(focus.at("us"),focus.at("id"));
        bool failure=rule.at("status")=="failure";
        if (!failure && (rule.at("status")!="success" || !incidents.watching(rule.at("layer")))) return;
        const Json& first=window.front()->data;
        unsigned start=first.at("id");
        auto find=[&](unsigned id)->const Json* {
            if (id<start || id-start>=window.size()) return nullptr;
            const Json& p=window[id-start]->data;
            return p.at("id")==id?&p:nullptr;
        };
        const Json* peer=find(focus.at("related"));
        if (!timeline::matches(rule,focus,peer)) {
            if (failure) ++unverified;
            return;
        }
        const auto evidence=timeline::collect(focus,find);
        if (evidence.conflict || !evidence.missing.empty()) {
            if (failure) ++unverified;
            return;
        }
        if (focus.at("op")=="TCP_OPEN") {
            peer=find(peer->at("related"));
            if (!timeline::opening_syn(focus,peer)) return;
        }
        const auto& props=spec.at("properties");
        if (evidence.ids.size()>props.at("frames").at("maxItems")) {
            if (failure) ++oversize;
            return;
        }

        std::map<string,unsigned> peers;
        auto alias=[&](const Json& endpoint)->unsigned {
            const string& addr=endpoint.get_ref<const string&>();
            if (addr.empty()) return 0;
            return peers.try_emplace(addr,peers.size()+1).first->second;
        };
        Json frames=Json::array();
        for (unsigned id:evidence.ids) {
            const Json& p=*find(id);
            Json layers=Json::array();
            for (const auto& layer:p.at("layers"))
                layers.push_back({{"name",layer.at("name")},{"n",layer.at("n")}});
            // The SYN's optional DNS association is outside the diagnosis.
            bool syn=p.at("op")=="TCP_SYN";
            Json row={{"id",id},{"flow",p.at("flow")},{"size",p.at("size")},{"op",p.at("op")},
                      {"related",syn?Json(0u):p.at("related")},
                      {"additionalFrames",syn?Json::array():p.value("additionalFrames",Json::array())},
                      {"layers",std::move(layers)}};
            row["src"]=alias(p.at("src"));
            row["dst"]=alias(p.at("dst"));
            frames.push_back(std::move(row));
        }
        Json file={{"schema",props.at("schema").at("const")},{"decoder",props.at("decoder").at("default")},
                   {"ftlc",props.at("ftlc").at("default")},{"captureId",capture},{"mode","redacted"},
                   {"focus",focus.at("id")},{"frames",std::move(frames)}};
        string body=file.dump()+"\n";
        if (body.size()>limits.at("maxBytes") || body.size()>spec.at("x-maxBytes")) {
            if (failure) ++oversize;
            return;
        }
        size_t limit=limits.at("maxBytes");
        while (failure && !cases.empty() && (cases.size()>=limits.at("maxCases") ||
                                              bytes+incidents.bytes()+body.size()>limit)) {
            incidents.evict(cases.front().focus);
            bytes-=cases.front().bytes.size();
            cases.pop_front();
            ++evicted;
        }
        unsigned firstFrame=*evidence.ids.begin();
        incidents.observe(focus,*peer,rule,firstFrame,incidents.timed(firstFrame),body,
                          limit-bytes-incidents.bytes());
        if (failure) {
            bytes+=body.size();
            cases.push_back({capture+"#"+focus.at("id").dump(),focus.at("op"),
                             std::move(body),evidence.ids.size(),focus.at("id")});
        }
    }

    Json list() const {
        Json items=Json::array();
        for (auto it=cases.rbegin();it!=cases.rend();++it)
            items.push_back({{"id",it->id},{"op",it->op},{"frames",it->frames},{"bytes",it->bytes.size()}});
        return {{"enabled",true},{"limits",limits},{"bytes",bytes},{"retained",cases.size()},
                {"evicted",evicted},{"unverified",unverified},{"oversize",oversize},{"items",std::move(items)}};
    }

    string get(const string& id) const {
        for (const auto& item:cases) if (item.id==id) return item.bytes;
        throw Error("Unknown or expired failure citation.");
    }
};
}

#pragma once
#include "timeline.hpp"
#include <deque>

namespace app {
// A retained case owns only a compact v1 redacted file and a small index.
// No references into events, packet text, endpoints or clock values survive.
class FailureHistory {
    struct Case {
        string id, op, bytes;
        size_t frames;
    };
    std::deque<Case> cases;
    const string capture;
    const Json& spec=snapshot_schema();
    const Json& limits=timeline::table().spec.at("retention");
    size_t bytes=0, evicted=0, unverified=0, oversize=0;

public:
    explicit FailureHistory(string id):capture(std::move(id)) {}
    // Only a contiguous native decode calls observe. Never import or
    // reinterpret a reported snapshot as a freshly observed failure.
    void observe(const auto& window) {
        const Json& focus=window.back()->data;
        const auto& rule=timeline::table().get(focus);
        if (rule.at("status")!="failure") return;
        const Json& first=window.front()->data;
        unsigned start=first.at("id");
        auto find=[&](unsigned id)->const Json* {
            if (id<start || id-start>=window.size()) return nullptr;
            const Json& p=window[id-start]->data;
            return p.at("id")==id?&p:nullptr;
        };
        if (!timeline::matches(rule,focus,find(focus.at("related")))) {
            ++unverified;
            return;
        }
        const auto evidence=timeline::collect(focus,find);
        if (evidence.conflict || !evidence.missing.empty()) {
            ++unverified;
            return;
        }
        const auto& props=spec.at("properties");
        if (evidence.ids.size()>props.at("frames").at("maxItems")) {
            ++oversize;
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
                   {"ftlc",props.at("ftlc").at("const")},{"captureId",capture},{"mode","redacted"},
                   {"focus",focus.at("id")},{"frames",std::move(frames)}};
        string body=file.dump()+"\n";
        if (body.size()>limits.at("maxBytes") || body.size()>spec.at("x-maxBytes")) {
            ++oversize;
            return;
        }
        while (!cases.empty() && (cases.size()>=limits.at("maxCases") ||
                                  bytes+body.size()>limits.at("maxBytes"))) {
            bytes-=cases.front().bytes.size();
            cases.pop_front();
            ++evicted;
        }
        bytes+=body.size();
        cases.push_back({capture+"#"+focus.at("id").dump(),focus.at("op"),std::move(body),evidence.ids.size()});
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

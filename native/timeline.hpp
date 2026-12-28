#pragma once
#include "host.hpp"
#include <charconv>
#include <cstring>
#include <set>
#include <unordered_map>

namespace app::timeline {
struct Rules {
    Json spec=Json::parse(asset("docs/flow-rules.json"));
    std::unordered_map<string, const Json*> by_op;
    Rules() {
        for (const auto& rule:spec.at("rules"))
            for (const auto& op:rule.at("ops")) by_op.emplace(op.get<string>(),&rule);
    }
    const Json& get(const Json& event) const {
        auto it=by_op.find(event.at("op").get_ref<const string&>());
        return it==by_op.end()?spec.at("fallback"):*it->second;
    }
};

inline unsigned parse_id(const string& id, bool flow) {
    unsigned n=0;
    const auto prefix=flow?"flow:":"packet:";
    const auto* end=id.data()+id.size();
    if (id.starts_with(prefix)) {
        auto [ptr,ec]=std::from_chars(id.data()+std::strlen(prefix),end,n);
        if (ec==std::errc{} && ptr==end && n && id==prefix+std::to_string(n)) return n;
    }
    throw Error("Use a retained packet ID, snapshot citation or flow ID.");
}

inline bool has_layer(const Json& event,const Json& layer) {
    return std::ranges::any_of(event.at("layers"),[&](const auto& l) {
        return l.at("name")==layer && l.at("n")>0;
    });
}

inline const Rules& table() {
    static const Rules rules;
    return rules;
}

inline bool matches(const Json& rule,const Json& anchor,const Json* peer) {
    return rule.contains("matches") && anchor.at("flow")!=0 && peer && peer->at("flow")==anchor.at("flow") &&
        std::ranges::contains(rule.at("matches"),peer->at("op")) &&
        anchor.at("src")!="" && anchor.at("dst")!="" && anchor.at("src")!=anchor.at("dst") &&
        peer->at("src")==anchor.at("dst") && peer->at("dst")==anchor.at("src") &&
        has_layer(*peer,rule.at("layer")) && has_layer(anchor,rule.at("layer"));
}

inline bool opening_syn(const Json& ack,const Json* syn) {
    return syn && syn->at("op")=="TCP_SYN" && syn->at("src")==ack.at("src")
        && syn->at("dst")==ack.at("dst") && has_layer(*syn,"TCP");
}

struct Evidence {
    std::set<unsigned> ids,missing;
    bool conflict=false;
};

inline Evidence collect(const Json& anchor,const auto& find) {
    // Collect the contributing frames, stopping at a SYN. A possible earlier
    // DNS association is never proof of a TCP or HTTP outcome.
    Evidence result;
    auto& [evidence,missing,conflict]=result;
    vector<unsigned> todo{anchor.at("id").get<unsigned>()};
    while (!todo.empty()) {
        auto id=todo.back();
        todo.pop_back();
        auto p=find(id);
        if (!p) {missing.insert(id);continue;}
        if (p->at("flow")!=anchor.at("flow")) {conflict=true;continue;}
        if (!evidence.insert(id).second || p->at("op")=="TCP_SYN") continue;
        if (p->at("related")!=0) todo.push_back(p->at("related"));
        if (p->contains("additionalFrames"))
            for (const auto& extra:p->at("additionalFrames")) todo.push_back(extra);
    }
    return result;
}

// Work on one immutable window. No query touches the capture helper or reads
// evidence text. The rule vocabulary and result shape are shared with the TUI.
inline Json report(const auto& events, const Json& args, bool list, bool rotated) {
    const auto& rules=table();
    const string key=args.at("id");
    const bool by_flow=key.starts_with("flow:");
    const unsigned requested=parse_id(key,by_flow);
    std::unordered_map<unsigned,const Json*> index;
    for (const auto& record:events) index.emplace(record->data.at("id").template get<unsigned>(),&record->data);
    auto find=[&](unsigned id)->const Json* {
        auto it=index.find(id);
        return it==index.end()?nullptr:it->second;
    };
    const Json* selected=by_flow?nullptr:find(requested);
    if (!by_flow && !selected) throw Error("Packet outside the retained window.");
    unsigned flow=by_flow?requested:selected->at("flow").get<unsigned>();
    vector<const Json*> rows;
    for (const auto& record:events) {
        const Json& p=record->data;
        if (flow?p.at("flow")==flow:&p==selected) rows.push_back(&p);
    }
    if (rows.empty()) throw Error("Unknown flow or outside the retained window.");
    const auto& first=*rows.front();
    const bool snapshot=first.contains("captureId");
    const string prefix=snapshot?first.at("captureId").get<string>()+"#":"packet:";
    auto cite=[&](unsigned n){return prefix+std::to_string(n);};
    string clock=snapshot?"unavailable":"relative";
    const Json* best=nullptr;
    const Json* reply=nullptr;
    Json dns=nullptr;
    uint64_t last=0;
    for (const Json* p:rows) {
        const auto& rule=rules.get(*p);
        if (!best || rule.value("rank",0)>=rules.get(*best).value("rank",0)) best=p;
        if (selected && p->at("related")==requested && rule.contains("matches") &&
            std::ranges::contains(rule.at("matches"),selected->at("op")) &&
            (!reply || rule.at("rank")>=rules.get(*reply).at("rank"))) reply=p;
        if (!snapshot) {
            auto now=p->at("us").get<uint64_t>();
            if (last>now) clock="nonmonotonic";
            last=now;
        }
        if (p->at("op")=="TCP_SYN" && p->at("related")!=0 && dns.is_null()) {
            unsigned ref=p->at("related");
            const auto* other=find(ref);
            if (!other || other->at("op")=="DNS_ANSWER" || other->at("op")=="DNS_IPV6")
                dns={{"kind","possible_dns_match"},{"from",cite(p->at("id"))},
                     {"to",cite(ref)},{"available",other!=nullptr}};
        }
    }
    // A selected request must not inherit another request's outcome.
    const Json& anchor=reply?*reply:selected && rules.get(*selected).contains("ops")?*selected:*best;
    const auto& rule=rules.get(anchor);
    const bool paired=rule.contains("matches");
    const auto* peer=find(anchor.at("related"));
    bool match=matches(rule,anchor,peer);
    if (match && anchor.at("op")=="TCP_OPEN") {
        match=opening_syn(anchor,find(peer->at("related")));
    }
    const auto [evidence,missing,conflict]=collect(anchor,find);
    const Json& finding=!missing.empty()?rules.spec.at("gap"):
        (conflict || (paired && !match))?rules.spec.at("unpaired"):rule;
    const bool timed=clock=="relative";
    auto elapsed=[&](const Json& p,const Json& start)->Json {
        if (!timed) return nullptr;
        return p.at("us").get<uint64_t>()-start.at("us").get<uint64_t>();
    };
    Json citations=Json::array();
    for (unsigned id:evidence) citations.push_back(cite(id));
    Json diagnosis={{"status",finding.at("status")},{"layer",rule.at("layer")},
        {"title",finding.at("title")},{"observed",finding.at("observed")},{"unknown",finding.at("unknown")},
        {"anchor",cite(anchor.at("id"))},{"citations",std::move(citations)},{"missingFrames",missing},
        {"responseUs",match && missing.empty() && !conflict?elapsed(anchor,*peer):Json(nullptr)}};
    Json result={{"flow",flow?Json("flow:"+std::to_string(flow)):Json(nullptr)},
        {"scope",snapshot?"snapshot":rotated?"retained":"capture"},
        {"total",rows.size()},{"clock",clock},{"durationUs",elapsed(*rows.back(),first)},
        {"possibleDns",std::move(dns)},{"diagnosis",std::move(diagnosis)}};
    if (!list) return result;
    size_t start=args.value("offset",0),limit=args.value("limit",20);
    Json items=Json::array();
    for (size_t k=start;k<rows.size() && k<start+limit;k++) {
        const Json& p=*rows[k];
        string direction="unknown";
        if (first.at("src")!=first.at("dst") && first.at("src")!="" && first.at("dst")!="") {
            if (p.at("src")==first.at("src") && p.at("dst")==first.at("dst")) direction="A>B";
            if (p.at("src")==first.at("dst") && p.at("dst")==first.at("src")) direction="B>A";
        }
        items.push_back({{"frame",p.at("id")},{"citation",cite(p.at("id"))},{"op",p.at("op")},
            {"relativeUs",elapsed(p,first)},{"bytes",p.at("size")},{"direction",direction},
            {"related",p.at("related")==0?Json(nullptr):Json(cite(p.at("related")))}});
    }
    result["items"]=std::move(items);
    result["nextOffset"]=start+limit<rows.size()?Json(start+limit):Json(nullptr);
    return result;
}
}

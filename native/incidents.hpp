#pragma once
#include "timeline.hpp"
#include <functional>
#include <deque>

namespace app {
// A local equality hint for the decoded target. Never serialize the tag, the
// input strings or its independent salt. It is not a security identifier.
class IncidentIndex {
    struct Hit {
        unsigned frame,flow;
        string op;
        uint64_t at;
    };
    struct Group {
        string id,layer;
        size_t tag;
        uint64_t start;
        std::deque<Hit> hits;
        bool timed,active,partial=false;
        string retry;
        unsigned last;
        uint64_t retryAt=0;
    };
    vector<Group> groups; // newest activity last, at most one per retained failure
    const string capture,salt=token();
    const uint64_t span=timeline::table().spec.at("incidents").at("windowUs");
    uint64_t previous=0,elapsed=0;
    unsigned clockStart=0;
    size_t retryBytes=0,skipped=0;

    size_t tag(const Json& request) const {
        auto text=[&](const char* field)->const string& { return request.at(field).get_ref<const string&>(); };
        const string& src=text("src");
        string key=salt+src.substr(0,src.rfind(':'))+"|"+text("dst")+"|"+text("op")+"|";
        const string& line=text("evidence");
        if (text("op").starts_with("HTTP_")) key+=std::to_string(request.value("httpTarget",0u));
        if (text("op").starts_with("DNS_")) {
            key+=timeline::has_layer(request,"UDP")?"udp|":"tcp|";
            key+=line.substr(line.find(" / "));
        }
        return std::hash<string>{}(key);
    }

    Json summary(const Group& g,bool detail) const {
        std::set<unsigned> flows;
        Json ops=Json::array(),events=Json::array();
        auto gap=[&](uint64_t at)->Json {
            return g.timed?Json(at-g.hits.front().at):Json(nullptr);
        };
        for (const auto& hit:g.hits) {
            flows.insert(hit.flow);
            if (!std::ranges::contains(ops,Json(hit.op))) ops.push_back(hit.op);
            if (detail) events.push_back({{"id",capture+"#"+std::to_string(hit.frame)},
                {"flow",hit.flow},{"op",hit.op},{"elapsedUs",gap(hit.at)}});
        }
        Json result={{"id",g.id},{"layer",g.layer},{"ops",ops},{"failures",g.hits.size()},
            {"flowCount",flows.size()},{"partial",g.partial},{"firstFrame",g.hits.front().frame},
            {"lastFrame",g.last},{"spanUs",gap(g.hits.back().at)},
            {"status",g.retry.empty()?"no_success_observed":g.layer=="HTTP"?"possible_retry":"retry_succeeded"}};
        if (detail) {
            result["events"]=std::move(events);
            result["recovery"]=g.retry.empty()?Json(nullptr):
                Json{{"elapsedUs",gap(g.retryAt)},{"snapshot",Json::parse(g.retry)}};
        }
        return result;
    }

public:
    explicit IncidentIndex(const string& id):capture(id) {}
    size_t bytes() const { return retryBytes; }
    void clock(uint64_t now,unsigned frame) {
        if (!clockStart || now<previous) {
            for (auto& group:groups) group.active=false;
            elapsed=0;
            clockStart=frame;
        } else elapsed+=now-previous;
        previous=now;
    }
    bool timed(unsigned first) const { return first>=clockStart; }
    bool watching(const Json& layer) const {
        return std::ranges::any_of(groups,[&](const Group& g) {
            return g.active && elapsed-g.start<=span && layer==g.layer;
        });
    }
    void evict(unsigned frame) {
        for (auto it=groups.begin();it!=groups.end();++it) {
            if (it->hits.front().frame!=frame) continue;
            it->hits.pop_front();
            it->partial=true;
            if (it->hits.empty()) {
                retryBytes-=it->retry.size();
                groups.erase(it);
            }
            return;
        }
    }
    // Only verified complete exchanges enter the index. A concurrent success
    // whose request began before the failure is not a retry.
    void observe(const Json& anchor,const Json& request,const Json& rule,unsigned first,
                 bool timed,const string& body,size_t available) {
        const auto key=tag(request);
        bool comparable=rule.at("layer")!="HTTP" || request.contains("httpTarget");
        unsigned frame=anchor.at("id");
        auto it=std::ranges::find_if(groups,[&](const Group& g) {
            return comparable && timed && g.active && g.tag==key && g.layer==rule.at("layer").get_ref<const string&>() && elapsed-g.start<=span;
        });
        bool success=rule.at("status")=="success";
        if (success && (it==groups.end() || first<=it->last)) return;
        if (it==groups.end()) {
            groups.push_back({capture+"#i"+std::to_string(frame),rule.at("layer"),key,elapsed,
                              {},timed,timed && comparable,false,{},frame});
        } else {
            if (success && body.size()>available) {++skipped;return;}
            std::rotate(it,it+1,groups.end());
        }
        auto& group=groups.back();
        group.last=frame;
        if (success) {
            group.active=false;
            group.retry=body;
            retryBytes+=body.size();
            group.retryAt=elapsed;
        } else group.hits.push_back({frame,anchor.at("flow"),anchor.at("op"),elapsed});
    }
    Json list() const {
        Json items=Json::array();
        for (auto it=groups.rbegin();it!=groups.rend();++it) items.push_back(summary(*it,false));
        return {{"enabled",true},{"windowUs",span},{"retryBytes",retryBytes},
                {"skippedRetries",skipped},{"items",std::move(items)}};
    }
    Json get(const string& id) const {
        for (const auto& group:groups) if (group.id==id) return summary(group,true);
        throw Error("Unknown or expired incident ID.");
    }
};
}

#pragma once
#include "failures.hpp"
#include <deque>
#include <set>
#include <sstream>
#include <unordered_map>

namespace app {
struct Event {
    Json data;
    size_t size;
};
using Events = std::deque<std::shared_ptr<const Event>>;

inline string lower(string s) {
    for (char& ch : s) if (ch >= 'A' && ch <= 'Z') ch += 'a'-'A';
    return s;
}

class Graph {
    struct Edge { string from, relation, to; };
    vector<Json> nodes;
    vector<Edge> edges;
    std::unordered_map<string, size_t> index;

    static Json summary(const Json& item) {
        Json brief;
        for (const auto* key : {"id","kind","label","count","citation","missingFrame"})
            if (item.contains(key)) brief[key] = item.at(key);
        return brief;
    }

    void add(const Json& e) {
        auto id = e.at("id").get<unsigned>();
        auto pid = "packet:" + std::to_string(id);
        Json packet = e;
        packet.erase("httpTarget");
        packet["id"] = pid;
        packet["frame"] = id;
        packet["kind"] = "packet";
        packet["label"] = "#" + std::to_string(id) + " " + e.at("op").get<string>() + " — " + e.at("title").get<string>();
        size_t offset = 0;
        for (Json& layer : packet["layers"]) {
            layer["offset"] = offset;
            offset += layer.at("n").get<size_t>();
        }
        index[pid] = nodes.size();
        nodes.push_back(std::move(packet));
        std::set<string> seen;
        auto link = [&](const string& kind, const string& value, const string& relation) {
            if (value.empty()) return;
            string key = kind + ":" + value;
            if (seen.insert(key).second) {
                if (index.emplace(key, nodes.size()).second) {
                    nodes.push_back({{"id",key},{"kind",kind},{"label",value},{"count",0},{"bytes",0}});
                }
                Json& node = nodes[index.at(key)];
                node["count"] = node["count"].get<size_t>() + 1;
                node["bytes"] = node["bytes"].get<size_t>() + e.at("size").get<size_t>();
            } else if (kind == "protocol") return;
            edges.push_back({pid,relation,key});
        };
        if (e.at("flow") != 0) link("flow", e.at("flow").dump(), "in_flow");
        link("endpoint", e.at("src"), "from");
        link("endpoint", e.at("dst"), "to");
        link("operation", e.at("op"), "classified_as");
        for (auto& layer : e.at("layers")) link("protocol", layer.at("name"), "has_layer");
        if (e.contains("additionalFrames")) {
            for (const auto& frame : e.at("additionalFrames")) {
                auto previous = "packet:" + frame.dump();
                if (index.contains(previous)) edges.push_back({pid,"reassembled_from",previous});
            }
        }
        if (e.at("related") != 0) {
            string other = "packet:" + e.at("related").dump();
            nodes[index.at(pid)]["related_retained"] = index.contains(other);
            if (index.contains(other))
                edges.push_back({pid, e.at("op") == "TCP_SYN" ? "possible_dns_match" : "related_to", other});
        }
    }

public:
    explicit Graph(const Events& events) {
        for (auto& e : events) add(e->data);
    }
    Json query(const string& name, const Json& args) const {
        const size_t start = args.value("offset", 0), limit = args.value("limit", 20);
        Json result = {{"items",Json::array()}};
        size_t total = 0;
        auto include = [&] { ++total; return total > start && total <= start + limit; };
        if (name == "memory_search") {
            string kind = args.value("kind", "");
            std::istringstream input(lower(args.at("query")));
            vector<string> words;
            for (string word; input >> word;) words.push_back(std::move(word));
            for (const auto& node : nodes) {
                if (!kind.empty() && node.at("kind") != kind) continue;
                string text;
                for (const auto& field : node)
                    text += (field.is_string() ? field.get<string>() : field.dump()) + " ";
                text = lower(std::move(text));
                bool found = std::all_of(words.begin(), words.end(), [&](const auto& word) {
                    return text.contains(word);
                });
                if (found && include()) result["items"].push_back(summary(node));
            }
        } else {
            string id = args.at("id");
            if (!index.contains(id)) throw Error("Unknown node or outside the retained window.");
            if (name == "memory_get") return nodes[index.at(id)];
            result["id"] = id;
            for (const auto& [from,relation,to] : edges) {
                if (from != id && to != id) continue;
                if (include()) result["items"].push_back({
                    {"direction",from == id ? "out" : "in"}, {"relation",relation},
                    {"peer",summary(nodes[index.at(from == id ? to : from)])}});
            }
        }
        result["total"] = total;
        result["nextOffset"] = start + limit < total ? Json(start + limit) : Json(nullptr);
        return result;
    }
};

class Window {
    std::mutex mutex;
    Events events;
    size_t bytes = 0, decoded = 0;
    string status = "loading";
    Json investigation;
    std::unique_ptr<FailureHistory> history;
    std::chrono::steady_clock::time_point arrival=std::chrono::steady_clock::now();
public:
    // Configured only by the launcher, before starting the reader.
    void keep_failures(string id) { history=std::make_unique<FailureHistory>(std::move(id)); }
    string failure_file(const string& id) {
        std::lock_guard guard(mutex);
        if (!history) throw Error("Failure retention is off for this session.");
        return history->get(id);
    }
    void add(Json data, size_t size) {
        auto event = std::make_shared<const Event>(std::move(data), size);
        std::lock_guard guard(mutex);
        events.push_back(std::move(event));
        decoded++;
        arrival=std::chrono::steady_clock::now();
        bytes += size;
        while (events.size() > 4096 || bytes > 16*1024*1024) {
            bytes -= events.front()->size;
            events.pop_front();
        }
        if (history) history->observe(events);
    }
    std::pair<Events,uint64_t> observations() {
        std::lock_guard guard(mutex);
        if(!investigation.is_null()) throw Error("Snapshots have no discovery data.");
        auto idle=std::chrono::steady_clock::now()-arrival;
        return {events,std::chrono::duration_cast<std::chrono::microseconds>(idle).count()};
    }
    // Set once, before serving a file-backed session. Live windows never use it.
    void snapshot_info(Json info) { investigation=std::move(info); }
    bool running() { std::lock_guard guard(mutex); return status=="live"; }
    void state(string value) {
        std::lock_guard guard(mutex);
        status = std::move(value);
    }
    Json query(const string& name, const Json& args) {
        // No per-query graph construction holds up a live reader.
        std::unique_lock guard(mutex);
        if (name=="incident_get") {
            if (!history) throw Error("Failure retention is off for this session.");
            return history->incident_get(args.at("id"));
        }
        if (name=="incident_list" || name=="failure_list") {
            if (history && name=="incident_list") return history->incident_list();
            if (history) return history->list();
            return {{"enabled",false},{"items",Json::array()}};
        }
        Events snapshot = events;
        size_t total = decoded;
        string state = status;
        guard.unlock();
        if (name != "capture_summary") {
            Json local=args;
            if (!investigation.is_null() && args.contains("id")) {
                string id=args.at("id"), prefix=investigation.at("captureId").get<string>()+"#";
                if (id.starts_with(prefix)) local["id"]="packet:"+id.substr(prefix.size());
            }
            if (name=="flow_timeline" || name=="diagnose_flow")
                return timeline::report(snapshot,local,name=="flow_timeline",total>snapshot.size());
            return Graph(snapshot).query(name,local);
        }
        std::set<unsigned> flows;
        std::map<string, size_t> operations, protocols;
        for (const auto& record : snapshot) {
            const Json& e = record->data;
            if (e.at("flow") != 0) flows.insert(e.at("flow").get<unsigned>());
            operations[e.at("op").get<string>()]++;
            std::set<string> seen;
            for (auto& layer : e.at("layers")) {
                string key = layer.at("name");
                if (seen.insert(key).second) protocols[key]++;
            }
        }
        Json result={{"status",state},{"decoded",total},{"retained",snapshot.size()},
            {"evicted",total-snapshot.size()},{"flows",flows.size()},
            {"first",snapshot.empty() ? Json(nullptr) : snapshot.front()->data.at("id")},
            {"last",snapshot.empty() ? Json(nullptr) : snapshot.back()->data.at("id")},
            {"operations",operations},{"protocols",protocols}};
        if (!investigation.is_null()) result["snapshot"]=investigation;
        return result;
    }
};
}

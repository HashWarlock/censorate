#pragma once
#include "graph.hpp"
#include <ranges>

// A snapshot is an untrusted, bounded set of reported observations. It is never
// executed, passed to FTLC, or interpreted as a file name or capture request.
namespace app {
namespace snapshot {
inline void require(bool valid) {
    if (!valid) throw Error("Invalid or unsupported Censorate snapshot.");
}

inline unsigned number(const Json& value, unsigned maximum=UINT32_MAX) {
    require(value.is_number_unsigned() && value.get<uint64_t>()<=maximum);
    return value.get<unsigned>();
}

inline string field(const Json& value) {
    const string& s=value.get_ref<const string&>();
    require(s.size()<=4096 && std::ranges::none_of(s,[](unsigned char c){return c<32 || c==127;}));
    return s;
}

inline Json read(int fd, size_t limit) {
    string bytes;
    char buffer[8192];
    for (;;) {
#ifdef _WIN32
        int n=_read(fd,buffer,sizeof buffer);
#else
        auto n=::read(fd,buffer,sizeof buffer);
#endif
        if (n<0) throw Error("Cannot read snapshot.");
        if (!n) break;
        if (bytes.size()+n>limit) throw Error("Snapshot exceeds 1 MiB.");
        bytes.append(buffer,n);
    }
    auto guard=[](int depth, Json::parse_event_t, Json&){require(depth<=8);return true;};
    return Json::parse(bytes,guard);
}
}

inline void load_snapshot(int fd, Window& window) {
    using namespace snapshot;
    const Json spec=Json::parse(asset("docs/snapshot-v1.json"));
    const auto& props=spec.at("properties");
    const auto& defs=spec.at("$defs");
    Json titles=Json::object();
    for (const auto& op:defs.at("operation").at("oneOf"))
        titles[op.at("const").get<string>()]=op.at("title");
    Json file=snapshot::read(fd,spec.at("x-maxBytes"));
    require(file.is_object() && file.size()==7);
    require(std::ranges::contains(props.at("decoder").at("enum"),file.at("decoder")));
    for (auto key:{"schema","ftlc"}) require(file.at(key)==props.at(key).at("const"));
    const string capture=file.at("captureId");
    require(capture.size()==32 && capture.find_first_not_of("0123456789abcdef")==string::npos);
    const unsigned focus=number(file.at("focus"));
    const bool redacted=file.at("mode")=="redacted";
    require(redacted || file.at("mode")=="details");
    const auto& frames=file.at("frames");
    require(frames.is_array() && !frames.empty() && frames.size()<=number(props.at("frames").at("maxItems")));

    // Only the focus frame and its transitive earlier evidence may appear.
    // A missing contributor stays missing, even when other IDs are adjacent.
    std::set<unsigned> needed{focus};
    unsigned previous=0;
    std::map<unsigned,unsigned> gaps;
    for (const auto& frame:frames) {
        require(frame.is_object() && frame.size()==(redacted?9u:10u));
        unsigned id=number(frame.at("id"));
        require(id>previous && id<=focus);
        previous=id;
        unsigned flow=number(frame.at("flow")),size=number(frame.at("size"),262144);
        string op=field(frame.at("op"));
        require(file.at("decoder")!="0.5.0" || (op!="HTTP_4XX" && op!="HTTP_5XX"));
        const auto& title=titles.at(op);
        auto peer=[&](const Json& v) {
            if (!redacted) return field(v);
            unsigned i=number(v,256);
            return i?"Peer "+std::to_string(i):string{};
        };
        unsigned related=number(frame.at("related"));
        const auto& extra=frame.at("additionalFrames");
        require(extra.is_array() && extra.size()<=32 && (related || extra.empty()));
        std::set<unsigned> refs;
        unsigned missing=0;
        auto reference=[&](unsigned ref) {
            require(ref && ref<id && refs.insert(ref).second);
            if (!missing) missing=gaps.contains(ref)?gaps.at(ref):ref;
        };
        if (related) reference(related);
        for (const auto& item:extra) reference(number(item));
        gaps[id]=missing;
        const auto& layers=frame.at("layers");
        require(layers.is_array() && layers.size()<=64);
        Json fields=Json::array();
        unsigned remaining=size;
        for (const auto& part:layers) {
            require(part.is_object() && part.size()==(redacted?2u:3u));
            const auto& name=part.at("name");
            require(std::ranges::contains(defs.at("layerName").at("enum"),name));
            unsigned n=number(part.at("n"),remaining);
            remaining-=n;
            fields.push_back({{"name",name},{"n",n},{"detail",redacted?"Redacted":field(part.at("detail"))}});
        }
        require(!remaining);
        Json row={{"id",id},{"flow",flow},{"size",size},{"op",op},{"title",title},
                  {"src",peer(frame.at("src"))},{"dst",peer(frame.at("dst"))},
                  {"layers",std::move(fields)},{"related",related},{"confidence","Limited"},
                  {"evidence",redacted?op:field(frame.at("evidence"))},
                  {"citation",capture+"#"+std::to_string(id)},{"captureId",capture},
                  {"meaning",missing?"Incomplete evidence. A contributor is unavailable."
                                    :"Reported observation from an imported snapshot."}};
        if (!extra.empty()) row["additionalFrames"]=extra;
        if (missing) row["missingFrame"]=missing;
        size_t bytes=row.dump().size();
        window.add(std::move(row),bytes);
    }
    for (const auto& frame:frames | std::views::reverse) {
        require(needed.erase(number(frame.at("id")))==1);
        unsigned ref=number(frame.at("related"));
        if (ref) needed.insert(ref);
        for (const auto& item:frame.at("additionalFrames")) needed.insert(number(item));
    }
    require(previous==focus);
    file.erase("frames");
    file["missingFrames"]=needed;
    file["focusCitation"]=capture+"#"+std::to_string(focus);
    window.snapshot_info(std::move(file));
}
}

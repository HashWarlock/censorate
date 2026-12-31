#pragma once
// Endpoint and job semantics are shared with the standalone verifier. Only
// this fixed lab knows which two service exchanges must bracket the rescan.
#include "../native/remediation.hpp"
#include "../native/segmentation.hpp"

namespace supervised::repair {
using namespace recovery;
using app::ConfigFile;
using app::digest;

inline Json configuration(const string& root,const string& pin,const Json& keys){
    const auto bytes=ConfigFile(root+"/repair-trust.json").bytes(true);
    require(nac::hex64(pin) && digest(bytes)==pin,"repair_trust_changed");
    auto t=app::SignedFeed::parse(bytes);
    app::remediation::trust(t,keys.get<std::set<string>>());
    const auto& endpoint=t.at("endpoint");
    require(endpoint.at("site")=="Lab" && endpoint.at("mac")=="02:00:00:00:00:11" &&
        endpoint.at("asset")=="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" && endpoint.at("segment")=="untagged" &&
        t.at("process")=="QueueHelper","wrong_repair_scope");
    return t;
}
inline Json inputs(const string& root){
    return {{"claim",ConfigFile(root+"/completion.signed").bytes(true)},
            {"report",ConfigFile(root+"/endpoint.signed").bytes(true)}};
}
inline Json assess(const Json& run,const Json& trust,const Json& offer,const Json& evidence,
                   const Json& proof,const string& raw,uint64_t nowUs){
    shape(evidence,{"claim","report"});
    const auto& b=run.at("binding");
    const auto& events=run.at("events");
    // Each proposal has one report. The first two belong to quarantine.
    const Json* completed=nullptr;
    unsigned sequence=1;
    for(const auto& e:events){
        if(e.contains("proof")){
            const auto& p=e.at("proof");
            if(p.at("bytes")>=proof.at("bytes"))break;
            ++sequence;
            if(p.at("stage")==1)completed=&p;
        }
    }
    require(completed && proof.at("stage")==2 && !events.empty() && events.front().contains("approval"));
    const string isolate=events.front().at("approval");
    const auto quarantine=app::SignedFeed::parse(isolate.substr(129));
    require(quarantine.at("operation")=="quarantine" && quarantine.at("binding")==b &&
        quarantine.at("transaction")==run.at("id") && offer.at("binding")==b &&
        offer.at("transaction")==run.at("id") && offer.at("receipt")==services::receipt);
    Json request={{"schema","censorate.remediation-request.v1"},{"transaction",run.at("id")},
        {"quarantine",quarantine.at("id")},{"challenge",offer.at("id")},{"session",b.at("session")},
        {"start",b.at("start")},{"receipt",offer.at("receipt")},{"issued",offer.at("issued")},
        {"until",offer.at("until")},{"sequence",sequence}};
    const auto review=app::remediation::compare(trust,request,evidence.at("claim"),evidence.at("report"),nowUs);
    require(review.at("verified")==true && offer.at("claimSha256")==review.at("claimSha256") &&
        offer.at("reportSha256")==review.at("reportSha256"),"repair_unverified");
    require(raw.size()==proof.at("bytes") && proof.at("sha256")==digest(raw),"capture_changed");
    const auto packets=app::seg::decode(raw);
    const auto& post=app::seg::at(packets,completed->at("rows").at(4).at("reply"));
    const auto& lookup=app::seg::at(packets,proof.at("rows").at(4).at("request"));
    const auto& syn=app::seg::at(packets,proof.at("rows").at(1).at("syn"));
    const auto report=app::SignedFeed::parse(evidence.at("report").get<string>().substr(129));
    const auto& socket=report.at("batch").at("connections").front();
    require(post.at("us")<=review.at("completedUs") && review.at("completedUs")<syn.at("us") &&
        syn.at("us")>=offer.at("issued").get<uint64_t>()*1000000 && syn.at("us")<lookup.at("us") &&
        syn.at("src")==socket.at("local") && syn.at("dst")==socket.at("remote") &&
        syn.at("observation").at("mac")==socket.at("mac") && syn.at("observation").at("segment")==socket.at("segment") &&
        nac::endpoint::distance(syn.at("us"),socket.at("us"))<=nac::endpoint::skewUs,"unbound_recheck");
    return review;
}
} // namespace supervised::repair

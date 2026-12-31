#pragma once
// The repair service can attest to a job. Only a different, enrolled
// publisher can report the replacement that actually ran on the endpoint.
#include "endpoint_source.hpp"
#include "signed_feed.hpp"
#include "digest.hpp"
#include <chrono>

namespace app::remediation {
using nac::require;
using nac::shape;
using nac::endpoint::timeUs;
inline uint64_t nowUs(){
    return std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}
inline void trust(const Json& t,std::set<string> reserved={}){
    shape(t,{"schema","service","issuer","endpoint","process","policySha256","approvedSha256"});
    require(t.at("schema")=="censorate.remediation-trust.v1" && nac::label(t.at("service")) &&
        nac::label(t.at("process")) && nac::hex64(t.at("policySha256")) && nac::hex64(t.at("approvedSha256")));
    const auto pin=nac::endpoint::trust(t.at("endpoint").dump());
    for(const auto& key:{t.at("issuer"),pin.at("issuer")})
        require(nac::hex64(key) && reserved.insert(key).second,"distinct_issuers_required");
}
inline Json authenticated(const string& bytes,const string& key){
    require(bytes.size()<=8192);
    SignedFeed source;
    source.configure("remediation",key);
    return source.previousDocument(bytes);
}
inline bool receipt(const string& value){
    return !value.empty() && value.size()<=128 &&
        value.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._/-")==string::npos;
}
// The expected job and one-use challenge come from the caller's transaction,
// never from the observation. Replaying a journal supplies its original clock.
inline Json compare(const Json& t,const Json& request,const string& completion,const string& observation,uint64_t now){
    trust(t);
    shape(request,{"schema","transaction","quarantine","challenge","session","start","receipt","issued","until","sequence"});
    const auto& pin=t.at("endpoint");
    const auto job=authenticated(completion,t.at("issuer"));
    const auto scan=authenticated(observation,pin.at("issuer"));
    shape(job,{"schema","service","site","asset","mac","transaction","quarantine","session","start","receipt","completedUs","status"});
    require(job.at("schema")=="censorate.repair-claim.v1" && job.at("service")==t.at("service") &&
        request.at("schema")=="censorate.remediation-request.v1" && nac::label(request.at("session")) &&
        receipt(request.at("receipt")) && job.at("status")=="completed");
    for(auto k:{"site","asset","mac"})require(job.at(k)==pin.at(k));
    for(auto k:{"transaction","quarantine","session","start","receipt"})require(job.at(k)==request.at(k));
    std::set<string> ids;
    for(auto k:{"transaction","quarantine","challenge"})
        require(nac::hex64(request.at(k)) && ids.insert(request.at(k)).second);
    const auto start=SignedFeed::num(request.at("start")),issued=SignedFeed::num(request.at("issued")),
               until=SignedFeed::num(request.at("until")),done=timeUs(job.at("completedUs")),
               observed=timeUs(scan.at("issuedUs"));
    const auto sequence=timeUs(request.at("sequence"));
    require(start<=issued && issued<until && until-issued<=30 && now<until*1000000 &&
        done>=start*1000000 && done<observed && observed<=now && now-done<30000000 &&
        now-observed<10000000 && scan.at("challenge")==request.at("challenge") && scan.at("sequence")==sequence);
    // A minimal scope projection for the existing endpoint contract. The
    // supervisor separately authenticates the device's current attachment.
    Json scope={{"site",pin.at("site")},{"assets",Json::array({{
        {"site",pin.at("site")},{"id",pin.at("asset")},{"mac",pin.at("mac")},{"retired",false}}})}};
    const auto batch=nac::endpoint::verifiedReport(scan,pin,scope,now);
    const auto& socket=batch.at("connections").front();
    const auto& alert=batch.at("detections").front();
    for(auto row:{&socket,&alert}){
        const auto us=timeUs(row->at("us"));
        require(us>done && us>=issued*1000000 && now-us<10000000 && row->at("process")==t.at("process"));
    }
    require(scan.at("policySha256")==t.at("policySha256"));
    const auto& verdict=alert.at("verdict");
    const string reason=verdict=="malicious"?"detection_persists":
        verdict!="benign"?"inconclusive_verdict":
        scan.at("imageSha256")!=t.at("approvedSha256")?"unexpected_image":"replacement_verified";
    return {{"schema","censorate.remediation-review.v1"},{"reason",reason},
        {"verified",reason=="replacement_verified"},{"enforced",false},{"challenge",request.at("challenge")},
        {"claimSha256",digest(completion)},{"reportSha256",digest(observation)},
        {"completedUs",done},{"observedUs",observed},{"sequence",sequence}};
}
} // namespace app::remediation

#pragma once
// One disposable lab session. No transport, signing keys or file access.
// Replay validates the same transitions as a live adapter. Only the adapter
// that committed an intent can release it, never this replay.
#include "services.hpp"

namespace supervised {
using namespace recovery;
constexpr auto operatorName="Morgan Chen";
constexpr auto schema="censorate.lab-approval.v1";
constexpr uint64_t lifetime=30;

struct Workflow {
    string state="ready",reason="approval_required",operation,response,observed=prior;
    uint64_t intentTime=0,clock=0, sequence=0, observation=0, issued=0, expires=0;
    uint64_t repairClockUs=0;
    unsigned intents=0, released=0, lastFrame=0, counters[5]{};
    std::set<string> used;
    Json ticket;
    bool checking() const {return state=="unresolved";}
    string nextOperation() const {
        if(state=="ready")return "quarantine";
        if(state=="contained")return "restore";
        if(state=="retry_required")return "retry_restore";
        throw std::runtime_error("operation_blocked");
    }
    Json summary() const {
        return {{"state",state},{"reason",reason},{"operation",operation},{"observed",observed},
                {"intents",intents},{"released",released},{"response",response}};
    }
    Json proposal(const Json& run,const string& id,uint64_t now) const {
        auto op=nextOperation();
        bool isolate=op=="quarantine";
        const auto& b=run.at("binding");
        require(nac::hex64(id) && !used.contains(id),"duplicate_approval");
        require(now>=clock && now<b.at("sessionUntil").get<uint64_t>(),"session_expired");
        Json result={{"schema",schema},{"transaction",run.at("id")},{"actor",operatorName},
                {"id",id},{"operation",op},{"binding",b},{"from",isolate?prior:restricted},
                {"to",isolate?restricted:prior},{"receipt",isolate?Json(nullptr):Json(services::receipt)},
                {"issued",now},{"until",std::min(now+lifetime,b.at("sessionUntil").get<uint64_t>())}};
        if(run.contains("repairTrust")){
            result["schema"]="censorate.lab-approval.v2";
            result["repairTrust"]=run.at("repairTrust");
        }
        return result;
    }
    // A v2 rollback is signed only after the operator has seen both original
    // signed records. The adapter verifies these digests against the inputs.
    static Json signedProposal(Json proposal,const Json& approval) {
        if(proposal.contains("repairTrust") && proposal.at("operation")!="quarantine"){
            for(auto key:{"claimSha256","reportSha256"}){
                require(approval.contains(key) && nac::hex64(approval.at(key)),"approval_mismatch");
                proposal[key]=approval.at(key);
            }
        }
        return proposal;
    }
    // Step 0 proves initial printing. Step 1 completes repair, step 2
    // fetches the existing receipt. Step 3 proves a new print job.
    unsigned phase(const string& role) const {
        require(role==prior || role==restricted,"unexpected_role");
        if(!checking()) {
            bool isolate=nextOperation()=="quarantine";
            require(role==(isolate?prior:restricted),"role_changed");
            return isolate?0:2;
        }
        if(role==prior)return 3;
        return operation=="quarantine"?1:2;
    }
    void apply(const Json& event,const Json& run,const Json& approval=nullptr) {
        number(event.at("at"),4294967295ull);
        auto now=event.at("at").get<uint64_t>();
        require(now>=clock,"clock_error");
        const string kind=event.at("kind");
        const bool repair=run.contains("repairTrust") &&
            ((kind=="intent" && state!="ready") || (kind=="release" && operation!="quarantine"));
        if(repair){
            // A manager can publish in the same second as intent. Preserve
            // the verification clock for exact freshness checks on replay.
            number(event.at("verifiedUs"),9007199254740991ull);
            const auto us=event.at("verifiedUs").get<uint64_t>();
            require(us/1000000==now && us>=repairClockUs,"clock_error");
            repairClockUs=us;
        }
        if(kind=="reply"){
            shape(event,{"at","kind","result"});
            require(checking() && reason=="released","reply_blocked");
            response=event.at("result");
            require(response=="CoA-ACK" || response=="CoA-NAK" || response=="unknown","unknown_reply");
            reason="verification_required";
        } else if(kind=="halt" || kind=="suspend"){
            shape(event,{"at","kind","reason"});
            require(state!="restored" && state!="closed" && state!="held");
            if(kind=="suspend")require(checking());
            else state="held";
            reason=event.at("reason");
        } else {
            require(now<run.at("binding").at("sessionUntil").get<uint64_t>(),"session_expired");
            const auto& src=event.at("source");
            shape(src,{"accounting","readback","issued","role","aaaRecord","switchRecord"});
            for(auto k:{"issued","accounting","readback"})number(src.at(k),9007199254740991ull);
            require(src.at("accounting")>sequence && src.at("readback")>observation &&
                    src.at("issued")>=issued && src.at("issued")<=now &&
                    now-src.at("issued").get<uint64_t>()<10,"stale_source");
            sequence=src.at("accounting");observation=src.at("readback");issued=src.at("issued");
            observed=src.at("role");
            if(kind=="release"){
                if(repair)shape(event,{"at","kind","source","verifiedUs"});
                else shape(event,{"at","kind","source"});
                require(checking() && reason=="intent_saved" && observed==ticket.at("from").get<string>(),"role_changed");
                require(now<expires && now-intentTime<10,"approval_expired");
                ++released;reason="released";
            } else {
                const bool intent=kind=="intent",hold=kind=="repair_hold";
                require((intent && !checking()) || (kind=="verify" && checking()) ||
                        (hold && run.contains("repairTrust") && state=="contained"),"operation_blocked");
                if(intent) {
                    if(repair)shape(event,{"at","kind","source","proof","approval","repair","verifiedUs"});
                    else shape(event,{"at","kind","source","proof","approval"});
                    const uint64_t start=approval.at("issued");
                    require(start<=now && approval.dump()==signedProposal(proposal(run,approval.at("id"),start),approval).dump(),"approval_mismatch");
                    expires=approval.at("until");
                    require(now<expires,"approval_expired");
                } else shape(event,{"at","kind","source","proof"});
                const unsigned stage=phase(observed);
                const auto& proof=event.at("proof");
                shape(proof,{"stage","probes","rows","bytes","sha256","last"});
                number(proof.at("last"),1024);number(proof.at("bytes"),nac::max_file);
                require(proof.at("stage")==stage && nac::hex64(proof.at("sha256")) &&
                        serviceProof(proof.at("probes"),observed,lastFrame,counters) &&
                        proof.at("last")>=lastFrame,"service_unverified");
                lastFrame=proof.at("last");
                if(intent) {
                    intentTime=now;ticket=approval;operation=ticket.at("operation");response.clear();
                    require(used.insert(ticket.at("id")).second,"duplicate_approval");
                    ++intents;state="unresolved";reason="intent_saved";
                } else if(hold) {
                    state="held";reason="repair_unverified";
                } else if(operation=="quarantine") {
                    if(observed==restricted){state="contained";reason="quarantine_verified";}
                    else {state="closed";reason="quarantine_absent";}
                } else if(observed==prior) {
                    state="restored";reason="restoration_verified";
                } else {
                    state="retry_required";reason="still_quarantined";
                }
            }
        }
        clock=now;
    }
};
} // namespace supervised

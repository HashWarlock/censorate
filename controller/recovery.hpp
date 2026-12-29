#pragma once
// A single, bounded lab transaction. No transport or storage code. Rebuild
// the decision from the event sequence even when reading an exported journal.
#include "../native/nac.hpp"
#include <algorithm>

namespace recovery {
using nac::Json;
using nac::string;
using nac::require;
using nac::shape;
using Digest=string (*)(const string&);
constexpr size_t maxEvents=48;
constexpr const char *prior="Print only", *restricted="Quarantine";
constexpr const char *keys[]={"site","nas","port","segment","device","mac","user","session","start",
                               "sessionUntil","version","profile","revision","sha256","targetSha256"};

inline void number(const Json& n,uint64_t limit=1000000000) {
    require(n.is_number_unsigned() && n.get<uint64_t>()<=limit);
}
inline void identity(const Json& b) {
    require(b.is_object() && b.size()==std::size(keys));
    for(auto k:keys)require(b.contains(k));
    for(auto k:{"site","nas","segment","device","user","session","profile"})require(nac::label(b.at(k)));
    for(auto k:{"port","start","sessionUntil","version","revision"})number(b.at(k));
    require(nac::mac(b.at("mac")) && nac::hex64(b.at("sha256")) && nac::hex64(b.at("targetSha256")));
}
inline void validateApproval(const Json& a) {
    shape(a,{"id","actor","binding","previous","requested","issued","until"});
    require(nac::label(a.at("id")) && a.at("actor")=="Lab operator");
    const auto& b=a.at("binding");
    identity(b);
    require(b.at("site")=="Lab" && b.at("nas")=="Lab-SW" && b.at("port")==8 && b.at("segment")=="30" &&
            b.at("device")=="PR-01" && b.at("mac")=="02:00:00:00:00:11" && b.at("user")=="lab-printer" &&
            b.at("session")=="LAB-01" && b.at("profile")=="recovery-switch" &&
            b.at("version")==1 && b.at("revision")==1 && a.at("previous")==prior && a.at("requested")==restricted);
    number(a.at("issued"));number(a.at("until"));
    require(b.at("start")<=a.at("issued") && a.at("issued")<a.at("until") &&
            a.at("until")<=b.at("sessionUntil") && a.at("until").get<uint64_t>()-a.at("issued").get<uint64_t>()<=60);
}

// A reply must cite a subsequent frame. A denial must cite one hit on a
// specific drop rule. Missing evidence is never equivalent to a denial.
inline bool probe(const Json& p,unsigned index,bool allow,bool expectReply,
                  unsigned& lastFrame,unsigned (&counters)[5]) {
    shape(p,{"cookie","before","after","action","frame","reply"});
    for(auto key:{"cookie","before","after","frame","reply"})number(p.at(key));
    require(p.at("action")=="drop" || p.at("action")=="output:20");
    auto frame=p.at("frame").get<unsigned>(),reply=p.at("reply").get<unsigned>();
    require(frame>lastFrame && (!reply || reply>frame),"Repeated or invalid packet evidence.");
    lastFrame=reply?reply:frame;
    unsigned cookie=101+index;
    bool advanced=p.at("before").get<unsigned>()>=counters[index];
    counters[index]=std::max(counters[index],p.at("after").get<unsigned>());
    return advanced && p.at("cookie")==cookie && p.at("before").get<uint64_t>()+1==p.at("after").get<uint64_t>() &&
           p.at("action")== (allow?"output:20":"drop") && bool(reply)==expectReply;
}
inline bool serviceProof(const Json& probes,const string& role,unsigned& lastFrame,unsigned (&counters)[5]) {
    require(probes.is_array() && probes.size()<=5);
    bool valid=probes.size()==5;
    unsigned index=0;
    for(const auto& p:probes) {
        bool allow=index==3 || (index==0 && role==prior) || (index==4 && role==restricted);
        if(!probe(p,index,allow,allow,lastFrame,counters))valid=false;
        ++index;
    }
    return valid;
}

inline string mismatch(const Json& a,const Json& evidence,uint64_t now) {
    const auto& b=evidence.at("binding");
    for(auto k:keys)if(b.at(k)!=a.at("binding").at(k)){
        const string key=k;
        if(key=="version")return "policy_changed";
        if(key=="sha256" || key=="revision" || key=="profile")return "profile_changed";
        if(key=="targetSha256")return "target_changed";
        return "session_changed";
    }
    if(now>=b.at("sessionUntil").get<uint64_t>())return "session_expired";
    if(now>=a.at("until").get<uint64_t>())return "approval_expired";
    if(evidence.at("role")=="unavailable")return "readback_unavailable";
    if(evidence.at("role")!=prior && evidence.at("role")!=restricted)return "unexpected_role";
    return "";
}

struct Transaction {
    Json approval;
    string state="ready", reason="approved", operation, response, observed;
    uint64_t now;
    unsigned writes=0, lastFrame=0;
    std::set<string> requests;
    bool pending=false,read=false,invalidated=false;
    unsigned counters[5]={};

    explicit Transaction(const Json& a):approval(a) {
        validateApproval(a);
        now=a.at("issued").get<uint64_t>();
    }
    void apply(const Json& event) {
        const string kind=event.at("kind");
        number(event.at("at"));
        require(event.at("at")>=now,"Clock moved backwards.");
        now=event.at("at").get<uint64_t>();
        if(kind=="response"){
            shape(event,{"kind","at","result"});
            require(pending && response.empty() && !read);
            response=event.at("result").get<string>();
            require(response=="CoA-ACK" || response=="CoA-NAK" || response=="unknown");
            reason=response=="CoA-ACK"?"verify_required":response=="unknown"?"timeout":"rejected";
            return;
        }
        const auto& proof=event.at("evidence");
        shape(proof,{"binding","role","probes"});
        identity(proof.at("binding"));
        const string role=proof.at("role");
        require(role==prior || role==restricted || role=="unavailable" || role=="Onboarding");
        auto issue=mismatch(approval,proof,now);
        if(kind=="readback"){
            // Remember observed binding drift even if it changes back by
            // the next read. A one-use approval cannot follow a new login.
            shape(event,{"kind","at","evidence"});
            require(pending && !read && proof.at("probes").is_array() && proof.at("probes").empty());
            read=true;observed=role;
            invalidated=!issue.empty() && issue!="readback_unavailable";
            reason=invalidated?issue:"probes_required";
            return;
        }
        const bool services=serviceProof(proof.at("probes"),role,lastFrame,counters);
        if(issue.empty() && !services)issue="service_unverified";
        // A changed binding or approval invalidates this transaction permanently.
        // An outage or incomplete service proof can be reconciled in place.
        if(invalidated)issue=reason;
        if(kind=="intent") {
            shape(event,{"kind","at","evidence","operation","id","actor"});
            const string id=event.at("id"), op=event.at("operation");
            require(nac::label(id) && event.at("actor")=="Lab operator" &&
                    requests.insert(id).second,"Duplicate request or invalid operator.");
            require(!pending && issue.empty(),"Fresh session and service verification required.");
            require((state=="ready" && op=="quarantine" && role==prior && id==approval.at("id").get<string>()) ||
                    (state=="contained" && op=="restore" && role==restricted) ||
                    (state=="retry_required" && op=="retry_restore" && role==restricted),
                    "Operation is not authorized in this state.");
            operation=op;observed=role;response.clear();read=false;
            pending=true;++writes;state="unresolved";reason="intent_saved";
            return;
        }
        shape(event,{"kind","at","evidence"});
        require(kind=="verify" && (pending || state=="held" || state=="contained" || state=="retry_required"),
                "No operation to reconcile.");
        pending=false;observed=role;
        if(!issue.empty()){
            state="held";reason=issue;
            invalidated=issue!="service_unverified" && issue!="readback_unavailable";
            return;
        }
        if(operation=="quarantine"){
            if(role==restricted){state="contained";reason="quarantine_verified";}
            else {state="closed";reason="quarantine_absent";}
        }else if(role==prior){
            state="restored";reason="restoration_verified";
        }else{
            state="retry_required";reason="still_quarantined";
        }
    }
    Json summary() const {
        string action="Review binding and service evidence. Keep writes suspended.";
        if(state=="ready") action="Check current evidence before using this approval.";
        if(state=="unresolved") action="Read the session and probe every path before another write.";
        if(state=="contained") action="Keep quarantine in place until the operator authorizes restoration.";
        if(state=="restored") action="Prior access verified. No further action.";
        if(state=="closed") action="Quarantine is absent. Inspect the session and obtain a new approval.";
        if(state=="retry_required") action="Still quarantined. Investigate and separately authorize a restore retry.";
        if(state=="held"){
            if(reason=="unexpected_role")action="Investigate role drift and get a new approval before changing access.";
            if(reason=="session_changed")action="Leave the replacement session untouched. Identify its owner.";
            if(reason=="approval_expired" || reason=="session_expired")action="Revalidate identity and obtain a fresh approval.";
            if(reason=="policy_changed" || reason=="profile_changed" || reason=="target_changed")
                action="Review current policy and inventory pins. Obtain a new approval for any change.";
            if(reason=="readback_unavailable")action="Recover controller readback and repeat the independent probes.";
            if(reason=="service_unverified")action="Inspect service paths and repeat all five probes.";
        }
        return {{"state",state},{"reason",reason},{"action",action},{"operation",operation},
                {"observed",observed},{"response",response},{"intents",writes},
                {"attention",state=="held" || state=="unresolved" || state=="closed" || state=="retry_required"}};
    }
};

inline Json parse(const string& raw) {
    require(!raw.empty() && raw.size()<=nac::max_file && raw.find('\0')==string::npos);
    std::vector<std::set<string>> names;
    return Json::parse(raw,[&](int depth,Json::parse_event_t type,Json& v){
        require(depth<=10);
        if(type==Json::parse_event_t::object_start)names.emplace_back();
        if(type==Json::parse_event_t::key)require(names.back().insert(v.get<string>()).second);
        if(type==Json::parse_event_t::object_end)names.pop_back();
        return true;
    });
}
inline Json seal(const Json& data,Digest digest) {
    return {{"journal",data},{"sha256",digest(data.dump())}};
}
inline Transaction replay(const Json& doc,Digest digest) {
    shape(doc,{"journal","sha256"});
    const auto& data=doc.at("journal");
    require(doc.at("sha256")==digest(data.dump()),"Damaged recovery journal.");
    shape(data,{"schema","approval","events"});
    require(data.at("schema")=="censorate.recovery.v1");
    Transaction tx(data.at("approval"));
    const auto& rows=data.at("events");
    require(rows.is_array() && rows.size()<=maxEvents);
    for(const auto& e:rows)tx.apply(e);
    return tx;
}
inline Json review(const string& bytes,Digest digest) {
    auto doc=parse(bytes);
    auto tx=replay(doc,digest);
    auto result=tx.summary();
    result.update({{"schema","censorate.recovery-review.v1"},{"labOnly",true},{"enforced",false},
                   {"hardwareVerified",false},{"approval",tx.approval},{"sha256",doc.at("sha256")},
                   {"events",doc.at("journal").at("events")}});
    return result;
}
} // namespace recovery

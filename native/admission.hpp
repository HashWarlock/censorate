#pragma once
#include "review.hpp"

// An isolated, deterministic controller exercise. Neither the controller nor
// the transcript can be configured with an interface, URL, credential or role.
namespace nac::admission {
constexpr const char* fallback="Onboarding";
constexpr const char* printerRole="Print only";
constexpr const char* printer="02:00:00:00:00:11";
constexpr const char* guest="02:00:00:00:00:22";
constexpr const char* asset="PR-01";
constexpr const char* issuer="Lab switch";
constexpr unsigned maxActions=24;

// Only projections from the packaged, seven-frame training trace are used.
// Both readers check ordering, VLAN, source, time and the guest address reuse.
class Evidence {
    Inventory observations;
    unsigned count=0;
public:
    void observe(const Json& packet) {
        unsigned i=++count;
        require(i<=7 && packet.at(0)==i && packet.at(1)==(2*i-1)*1000000u &&
                packet.at(3)=="ARP_ANNOUNCE" && packet.at(4)==false && packet.at(5)==0);
        const auto& obs=packet.at(2);
        const unsigned suffix[]={0,10,41,10,41,41,52,53};
        require(obs.at("segment")=="30" && obs.value("source",1u)==1 && obs.at("mismatch")==false &&
                obs.at("mac")== (i==3?guest:printer) &&
                obs.at("address")=="192.0.2."+to_string(suffix[i]),"Unexpected admission lab evidence.");
        if(i<=3)observations.observe(i,packet.at(1),obs,"ARP_ANNOUNCE");
    }
    Json review() const {
        require(count==7,"The lab trace is incomplete.");
        auto cfg=empty();
        const string id(32,'a');
        cfg["assets"].push_back({{"id",id},{"name",asset},{"site","Lab"},{"owner","Facilities"},
            {"group","Printers"},{"mac",printer},{"retired",false}});
        cfg["rules"].push_back({{"site","Lab"},{"group","Printers"},{"proof","certificate"},
            {"service","Print service"},{"role",printerRole}});
        Json session={{"id","LAB-01"},{"mac",printer},{"segment","30"},{"port","Port 8"},
            {"role",fallback},{"managed",false},{"start",3},{"updated",5},{"expires",305},
            {"state","active"},{"asset",id},{"binding","matched"}};
        Json feed={{"mode","training"},{"status","ready"},{"now",5},{"coverage",{{"loss",false}}},
                   {"sessions",Json::array({session})}};
        auto review=compare(cfg,observations.evaluate(cfg),feed);
        const auto& rows=review.at("items");
        require(rows.size()==2 && rows[0].at("reason")=="role_differs" && rows[0].at("frame")==2 &&
            rows[0].at("proposed")==printerRole && rows[1].at("frame")==3 &&
            rows[1].at("reason")=="no_session" && rows[1].at("asset").is_null());
        return rows[0];
    }
};

// The current attachment, prior role and approval are separate snapshots.
// A channel fault can hide a completed write or leave the old role intact.
struct Attachment {
    string site="Lab",nas=issuer,port="Port 8",segment="30",device=asset,mac=printer;
    string credential="lab-printer",session="LAB-01";
    unsigned start=0,expires=300;
    bool operator==(const Attachment&) const = default;
};
struct Grant {
    Attachment binding;
    string prior,target;
    unsigned version=0,until=0;
};
class Controller {
    Attachment link;
    // An adjacent session must never be selected by an address or port prefix.
    std::map<string,string> roles={{"GUEST-09",fallback},{"LAB-01",fallback}};
public:
    const Attachment& attachment() const {return link;}
    string read() const {return roles.at(link.session);}
    string neighbor() const {return roles.at("GUEST-09");}
    bool replace(const Attachment& expected,const string& prior,const string& next) {
        if(link!=expected || read()!=prior || next==prior)return false;
        roles.at(link.session)=next;
        return true;
    }
    void connect(const Attachment& next,const string& initial) {
        require(!roles.contains(next.session));
        roles.erase(link.session);
        link=next;
        roles.emplace(link.session,initial);
    }
};

class Exercise {
    Controller control;
    unsigned now=0,version=1,frame=2;
    string stage="review",observed=fallback,reason="role_differs";
    Grant approval;
    bool loss=false,conflict=false,policy=false;
    Json events=Json::array();

    // An active session grant is single-use. A separate one-join rule is
    // evaluated on fresh authentication before consulting any later packet.
    bool eligible(const Attachment& a) const {
        return !loss && !conflict && a.site=="Lab" && a.nas==issuer && a.port=="Port 8" &&
               a.segment=="30" && a.device==asset && a.mac==printer &&
               a.credential=="lab-printer" && a.start<=now && now<a.expires;
    }
    bool check(bool joining=false) {
        const auto& a=control.attachment();
        if(loss)reason="packet_loss";
        else if(conflict)reason="conflicting_identity";
        else if(a!=approval.binding)reason="attachment_changed";
        else if(now>=a.expires)reason="session_expired";
        else if(now>=approval.until)reason="approval_expired";
        else if(version!=approval.version)reason="policy_changed";
        else if(!eligible(a))reason="identity_unconfirmed";
        else if(control.read()!=approval.prior)reason="role_changed";
        else if(approval.target!=printerRole || (joining && !policy))reason="policy_unavailable";
        else return true;
        stage="blocked";
        policy=false;
        observed=control.read();
        return false;
    }
    void approve(bool joining) {
        const auto& a=control.attachment();
        require(eligible(a) && control.read()==fallback);
        approval={a,control.read(),printerRole,version,std::min(now+60,a.expires)};
        policy=joining;
        stage=joining?"armed":"approved";
        reason=joining?"policy_approved":"session_approved";
    }
    void apply(const string& op) {
        if(op=="expire")now=approval.until;
        if(op=="expire_session")now=approval.binding.expires;
        if(op=="move") {
            auto moved=control.attachment();
            moved.port="Port 12";moved.session="LAB-MOVED";moved.start=now;
            control.connect(moved,fallback);
        }
        if(op=="policy_change")++version;
        if(op=="loss")loss=true;
        if(op=="conflict")conflict=true;
        if(op=="role_drift")control.replace(approval.binding,fallback,"Review");
        if(!check())return;
        require(control.replace(approval.binding,approval.prior,approval.target));
        observed.clear();
        stage=op=="timeout"?"uncertain":"checking";
        reason=op=="timeout"?"response_lost":"write_sent";
    }
    void readBack(bool restoring) {
        const auto& a=control.attachment();
        observed=control.read();
        if(a!=approval.binding || !eligible(a) || control.neighbor()!=fallback) {
            stage="halted";reason="scope_changed";return;
        }
        if(observed==(restoring?approval.prior:approval.target)) {
            stage=restoring?"restored":"active";
            frame=restoring?5:4;
            reason=restoring?"rollback_verified":"role_verified";
        } else if(restoring && observed==approval.target) {
            stage="retry";reason="rollback_needed";
        } else {
            stage="halted";reason="unexpected_role";
        }
    }
    void restore(const string& op) {
        if(op=="replace_before_restore") {
            Attachment replacement;
            replacement.session="LAB-NEW";
            replacement.start=now;
            control.connect(replacement,fallback);
        }
        const bool fail=op=="fail_restore";
        if(control.attachment()!=approval.binding || !eligible(control.attachment()) ||
           control.read()!=approval.target || control.neighbor()!=fallback) {
            stage="halted";reason="scope_changed";observed.clear();return;
        }
        if(!fail)require(control.replace(approval.binding,approval.target,approval.prior));
        observed.clear();
        stage=fail?"rollback_alert":"restoring";
        reason=fail?"rollback_failed":"rollback_sent";
    }
    void reconnect(bool rejoin,const string& op) {
        if(rejoin && !check(true))return;
        // Each connection has a separate fixture authentication result, even
        // if the last connection supplied a different certificate.
        Attachment next;
        next.session=rejoin?"LAB-02":"LAB-03";
        next.start=now;next.expires=now+300;
        if(op=="wrong_cert")next.credential="unrecognized";
        if(op=="wrong_port")next.port="Port 12";
        // This is an authentication event. No address or earlier packet is a
        // grant. Resolve the initial role before opening the virtual session.
        bool allow=policy && eligible(next) && version==approval.version && now<approval.until;
        control.connect(next,allow?approval.target:fallback);
        observed=control.read();
        frame=rejoin?6:7;
        if(rejoin) {
            stage=allow?"joined":"denied";
            reason=allow?"admitted_at_join":op=="wrong_port"?"port_mismatch":"credential_mismatch";
        } else {
            require(!policy && observed==fallback);
            stage="complete";reason="fallback_verified";
        }
    }
    Json actions() const {
        if(stage=="review")return {"approve"};
        if(stage=="approved")return {"apply","expire","expire_session","move","conflict","loss","policy_change","role_drift","timeout"};
        if(stage=="checking")return {"read","mismatch"};
        if(stage=="uncertain" || stage=="rollback_alert")return {"reconcile"};
        if(stage=="active" || stage=="retry")return {"restore","fail_restore","replace_before_restore"};
        if(stage=="restoring")return {"read"};
        if(stage=="restored")return {"approve_join"};
        if(stage=="armed")return {"join","wrong_cert","wrong_port","expire","withdraw"};
        if(stage=="joined" || stage=="denied")return {"withdraw"};
        if(stage=="withdrawn")return {"reconnect"};
        return Json::array();
    }
    void step(const string& op) {
        bool valid=false;
        for(const auto& choice:actions()) if(choice==op)valid=true;
        require(valid,"Invalid step for this admission state.");
        ++now;
        if(op=="approve" || op=="approve_join")approve(op=="approve_join");
        else if(stage=="approved")apply(op);
        else if(op=="read" || op=="reconcile" || op=="mismatch") {
            if(op=="mismatch")control.replace(approval.binding,approval.target,"Review");
            readBack(stage=="restoring" || stage=="rollback_alert");
        } else if(op=="restore" || op=="fail_restore" || op=="replace_before_restore")restore(op);
        else if(op=="withdraw") {
            policy=false;++version;stage="withdrawn";reason="policy_withdrawn";
        } else if(op=="expire") {
            now=approval.until;check(true);
        } else reconnect(op!="reconnect",op);
        require(control.neighbor()==fallback,"Neighbor role changed.");
        if(events.size()==maxActions && !actions().empty()) {
            stage="halted";reason="audit_limit";policy=false;
        }
        record(op);
    }
    void record(const string& op) {
        auto& a=control.attachment();
        Json row={{"step",op},{"time",now},{"stage",stage},{"reason",reason},{"session",a.session},
                  {"port",a.port},{"version",version},{"observed",observed.empty()?Json(nullptr):Json(observed)},
                  {"guest",control.neighbor()},{"frame",frame},{"policy",policy}};
        if(stage=="approved" || stage=="armed")
            row["approval"]={{"actor","Lab operator"},{"scope",stage=="armed"?"one_join":"active_session"},
                {"session",approval.binding.session},{"port",approval.binding.port},
                {"site",approval.binding.site},{"switch",approval.binding.nas},{"segment",approval.binding.segment},
                {"device",approval.binding.device},{"previous",approval.prior},{"target",approval.target},
                {"version",approval.version},{"until",approval.until}};
        events.push_back(std::move(row));
    }
public:
    Json run(const Evidence& evidence,const string& id,const Json& steps) {
        require(id.size()==32 && id.find_first_not_of("0123456789abcdef")==string::npos);
        require(steps.is_array() && steps.size()<=maxActions);
        const auto first=evidence.review();
        require(first.at("session")==control.attachment().session && first.at("current")==control.read() &&
                first.at("port")==control.attachment().port && first.at("segment")==control.attachment().segment);
        record("inspect");
        for(const auto& op:steps)step(op.get<string>());
        return {{"schema","censorate.admission.v1"},{"mode","training"},{"enforced",false},{"captureId",id},
                {"device",asset},{"firstFrame",1},{"before",fallback},{"requested",printerRole},{"guestFrame",3},
                {"events",events},{"next",actions()}};
    }
};

// Reconstruct the entire bounded exercise instead of trusting the supplied
// outcome, role or verification state. No replay crosses a live boundary.
inline Json audit(const Evidence& evidence,const Json& file) {
    const auto& records=file.at("events");
    require(records.is_array() && !records.empty() && records.size()<=maxActions+1);
    Json ops=Json::array();
    for(size_t i=1;i<records.size();++i)ops.push_back(records[i].at("step"));
    auto rebuilt=Exercise().run(evidence,file.at("captureId"),ops);
    require(rebuilt.dump()==file.dump(),"Admission report disagrees with the exercise.");
    return {{"reported",true},{"simulationOnly",true},{"enforced",false},{"report",rebuilt}};
}
} // namespace nac::admission

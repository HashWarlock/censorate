// Linux source lab only. No interface, socket, arbitrary target, shell or
// signing key. The sole output capable of changing the fixed NAS is 'change'.
#include "journal.hpp"
#include "remediation.hpp"
#include "../controller/approval.hpp"
#include "../controller/profile.hpp"
#include "../native/segmentation.hpp"
#include "../native/signed_feed.hpp"
#include <openssl/rand.h>

namespace {
using namespace supervised;
using app::digest;
using app::SignedFeed;
using app::ConfigFile;
constexpr auto filename="adapter.json";
uint64_t now() {return std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());}
string uniqueId() {
    unsigned char bytes[32];
    require(RAND_bytes(bytes,sizeof bytes)==1);
    return digest(string(reinterpret_cast<char*>(bytes),sizeof bytes));
}
Json mapping(const string& root) {
    auto profile=ConfigFile(root+"/mapping.json").bytes(true);
    auto target=ConfigFile(root+"/inventory.json").bytes(true);
    require(digest(profile)=="2f997ea854bbca8bb380acf6c0c19f37a5fb2c53b26be92851213a41bf0cb845","profile_changed");
    require(digest(target)=="f4556be3a16668f51b68524bf7df023a7614305b9330b04d40cd954e2d5a9a58","target_changed");
    auto report=controller::review(profile,&target,digest);
    require(report.at("status")=="compatible","mapping_blocked");
    return report.at("plan");
}
Json binding(const Json& plan,uint64_t start) {
    require(start && start<=4294966995ull);
    return {{"site","Lab"},{"device","PR-01"},{"nas","Lab-SW"},{"port",8u},{"segment","30"},
            {"mac","02:00:00:00:00:11"},{"user","lab-printer"},{"session","LAB-01"},
            {"start",start},{"sessionUntil",start+300},{"version",1u},{"profile",plan.at("profile")},
            {"revision",plan.at("revision")},{"sha256",plan.at("sha256")},{"targetSha256",plan.at("targetSha256")}};
}

// The sequence high-water marks are also replayed from disk. A restart
// cannot reset them, swap issuer pins or bless a different attachment.
struct Sources {
    SignedFeed aaa,sw,approver;
    Json pins;
    string aaaPath,switchPath;
    Sources(const string& root,string a,string b,string c):pins({a,b,c}) {
        require(a!=b && b!=c && a!=c,"distinct_issuers_required");
        aaaPath=root+"/aaa.signed";switchPath=root+"/switch.signed";
        aaa.configure(aaaPath,a);
        sw.configure(switchPath,b);
        approver.configure("lab-operator",c);
    }
    Json signature(const string& envelope) const {
        try {return approver.previousDocument(envelope);}
        catch(const std::exception&){throw std::runtime_error("invalid_signature");}
    }
    Json read(const Json& run,const Json& plan,uint64_t when,uint64_t after,const Json* saved=nullptr) const {
        const auto& b=run.at("binding");
        auto source=[&](const string& path,const char* key) -> string {
            if(saved)return saved->at(key);
            try {return ConfigFile(path).bytes(true);}
            catch(const std::exception&){throw std::runtime_error("source_unavailable");}
        };
        auto radius=source(aaaPath,"aaaRecord"),readback=source(switchPath,"switchRecord");
        require(radius.size()<=4096 && readback.size()<=4096,"source_too_large");
        Json auth,active;
        try {
            auth=aaa.previousDocument(radius);active=sw.previousDocument(readback);
            shape(auth,{"schema","site","interface","NAS-Identifier","sessions","issued","sequence"});
            require(auth.at("schema")=="censorate.radius.v2" && active.at("schema")=="censorate.readback.v1");
            for(auto doc:{&auth,&active}){
                require(doc->at("site")=="Lab" && doc->at("interface")=="dummy8" &&
                        doc->at("NAS-Identifier")==b.at("nas") && doc->at("sessions").is_array());
                SignedFeed::num(doc->at("sequence"),9007199254740991ull);
                require(SignedFeed::num(doc->at("issued"))<=when);
            }
            require(active.at("target")==plan.at("target") && active.at("targetSha256")==b.at("targetSha256"));
            for(auto& row:auth.at("sessions"))app::validateRadiusRow(row,auth.at("issued"),true);
            app::validateReadback(active,active.at("issued"));
        } catch(const std::exception&){throw std::runtime_error("source_invalid");}
        require(auth.at("sessions").size()==1 && active.at("sessions").size()==1,"ambiguous_session");
        const auto& r=auth.at("sessions").at(0);
        const auto& s=active.at("sessions").at(0);
        require(r.at("Acct-Status-Type")!="Stop" && r.at("Auth-Status")=="verified" &&
                r.at("Cert-SHA256")==run.at("enrollment") && r.at("Managed")==true,"identity_unverified");
        require(s.at("id")==b.at("session") && r.at("Acct-Session-Id")==b.at("session") &&
                s.at("port")=="Port 8" && r.at("NAS-Port-Id")=="Port 8" &&
                s.at("mac")==b.at("mac") && r.at("Calling-Station-Id")==b.at("mac") &&
                s.at("segment")==b.at("segment") && r.at("Tunnel-Private-Group-Id")==b.at("segment") &&
                s.at("start")==b.at("start") && r.at("Start-Time")==b.at("start") &&
                r.at("Expires-At")==b.at("sessionUntil"),"session_changed");
        require(when>=b.at("start") && when<b.at("sessionUntil"),"session_expired");
        // Accounting and readback have independent clocks. Collect both
        // after the preceding journal event, with the switch read last.
        require(auth.at("issued")==r.at("Event-Timestamp") && auth.at("issued")>=after &&
                active.at("issued")>=auth.at("issued") &&
                when-auth.at("issued").get<uint64_t>()<10,"stale_source");
        string role=r.at("Filter-Id");
        require((role==prior || role==restricted) &&
                plan.at("mappings").at(role).at("value")==s.at("roleValue"),"role_disagreement");
        return {{"role",role},{"issued",active.at("issued")},{"accounting",auth.at("sequence")},
                {"readback",active.at("sequence")},{"aaaRecord",radius},{"switchRecord",readback}};
    }
};

struct Adapter {
    const string root;
    int dir;
    Sources& sources;
    Json run,plan,offer,repairTrust;
    Workflow flow;
    bool localIntent=false,localRelease=false;
    uint64_t sampleAfter=0;
    size_t bytes=0;
    string hash;
    std::set<unsigned> flows;

    Adapter(string path,int fd,Sources& keys,bool create,uint64_t start,const string& enrollment,const string& repairPin):
        root(std::move(path)),dir(fd),sources(keys),plan(mapping(root)) {
        if(!repairPin.empty())repairTrust=repair::configuration(root,repairPin,sources.pins);
        if(create) {
            struct stat st{};
            require(fstatat(dir,filename,&st,AT_SYMLINK_NOFOLLOW) && errno==ENOENT,"journal_exists");
            run={{"schema","censorate.supervised.v1"},{"id",uniqueId()},{"pins",sources.pins},
                 {"binding",binding(plan,start)},{"enrollment",enrollment},
                 {"events",Json::array()}};
            if(!repairTrust.is_null()){
                run["schema"]="censorate.supervised.v2";
                run["repairTrust"]=repairPin;
            }
            auto initial=current();
            require(initial.at("role")==prior,"unexpected_role");
            run["initial"]=initial;
            save();
        } else {
            auto doc=journal::load(dir,filename);
            shape(doc,{"journal","sha256"});
            run=doc.at("journal");
            require(doc.at("sha256")==digest(run.dump()),"damaged_journal");
        }
        if(repairTrust.is_null()){
            shape(run,{"schema","id","pins","binding","enrollment","initial","events"});
            require(run.at("schema")=="censorate.supervised.v1","invalid_journal");
        }else{
            shape(run,{"schema","id","pins","binding","enrollment","initial","events","repairTrust"});
            require(run.at("schema")=="censorate.supervised.v2" && run.at("repairTrust")==repairPin,"invalid_journal");
        }
        require(run.at("pins")==sources.pins &&
                nac::hex64(enrollment) && run.at("enrollment")==enrollment && nac::hex64(run.at("id")) &&
                run.at("binding")==binding(plan,run.at("binding").at("start")) &&
                run.at("events").is_array() && run.at("events").size()<=maxEvents,"invalid_journal");
        const auto& initial=run.at("initial");
        require(initial.at("role")==prior && initial==sources.read(run,plan,initial.at("issued"),0,&initial));
        flow.sequence=initial.at("accounting");flow.observation=initial.at("readback");
        flow.issued=flow.clock=initial.at("issued");
        const Json* previous=nullptr;
        for(const auto& e:run.at("events")) {
            if(e.contains("source")) {
                const auto& src=e.at("source");
                require(src==sources.read(run,plan,e.at("at"),flow.clock,&src),"inconsistent_source");
            }
            if(e.contains("proof"))recheck(e);
            if(!repairTrust.is_null() && (e.contains("repair") ||
               (e.at("kind")=="release" && flow.operation!="quarantine"))){
                require(e.contains("repair") || previous,"missing_repair");
                const auto& intent=e.contains("repair")?e:*previous;
                const auto& p=intent.at("proof");
                const auto a=sources.signature(intent.at("approval"));
                repair::assess(run,repairTrust,a,intent.at("repair"),p,capture().substr(0,p.at("bytes").get<size_t>()),
                               nac::endpoint::timeUs(e.at("verifiedUs")));
            }
            flow.apply(e,run,e.contains("approval")?sources.signature(e.at("approval")):Json(nullptr));
            previous=&e;
            if(e.contains("proof"))retain(e.at("proof"));
        }
        require(now()>=flow.clock,"clock_error");
    }
    void save() const {journal::commit(dir,filename,seal(run,digest));}
    Json current() {
        require(plan==mapping(root),"mapping_changed");
        auto policy=recovery::parse(ConfigFile(root+"/policy.json").bytes(true));
        require(policy==Json{{"site","Lab"},{"version",1u},{"device","PR-01"},{"role",prior}},"policy_changed");
        return sources.read(run,plan,now(),flow.clock);
    }
    void record(Json e) {
        require(run.at("events").size()<maxEvents,"journal_full");
        e["at"]=e.contains("verifiedUs")?e.at("verifiedUs").get<uint64_t>()/1000000:now();
        auto next=flow;
        next.apply(e,run,e.contains("approval")?sources.signature(e.at("approval")):Json(nullptr));
        run.at("events").push_back(e);
        save();
        flow=std::move(next);
        if(e.contains("proof"))retain(e.at("proof"));
    }
    void retain(const Json& proof) {
        require(proof.at("bytes")>bytes && proof.at("rows").size()==5);
        bytes=proof.at("bytes");hash=proof.at("sha256");
        for(const auto& row:proof.at("rows"))require(flows.insert(row.at("flow").get<unsigned>()).second);
    }
    string capture() const {
        auto raw=ConfigFile(root+"/services.pcap").bytes(true);
        require(!bytes || (raw.size()>=bytes && digest(raw.substr(0,bytes))==hash),"capture_changed");
        return raw;
    }
    void recheck(const Json& event) {
        const auto& p=event.at("proof");
        const auto& role=event.at("source").at("role");
        auto stage=flow.phase(role);
        Json trials=Json::array();
        require(p.at("rows").is_array() && p.at("rows").size()==5);
        for(unsigned i=0;i<5;++i) {
            const auto& r=p.at("rows").at(i);
            auto received=r.contains("reply")?services::expected(stage,services::paths[i].port):"";
            trials.push_back({{"syn",r.at("syn")},{"counter",r.at("counter")},{"received",received}});
        }
        sampleAfter=(event.contains("approval")?sources.signature(event.at("approval")).at("issued").get<uint64_t>():flow.clock)*1000000;
        auto raw=capture().substr(0,p.at("bytes").get<size_t>());
        require(proof({{"trials",trials}},role,raw,event.at("at"))==p,"inconsistent_capture");
    }
    Json proof(const Json& msg,const string& role,const string& raw,uint64_t when) const {
        const auto stage=flow.phase(role);
        auto packets=app::seg::decode(raw);
        Json input={{"trials",msg.at("trials")}};
        for(const auto& t:input.at("trials"))shape(t,{"syn","counter","received"});
        app::seg::resolveTrials(packets,input);
        auto seen=flows;
        auto [probes,rows]=services::observeTrials(input,stage,"restored",seen);
        unsigned last=flow.lastFrame;
        for(const auto& t:input.at("trials")){
            const auto& syn=t.at("syn");
            require(syn.at("id")>last && syn.at("us")>=sampleAfter &&
                    syn.at("us").get<uint64_t>()/1000000<=when,"stale_probe");
            last=t.at("last");
        }
        require(last==packets.size() && raw.size()>bytes &&
                packets.back().at("us").get<uint64_t>()/1000000<=when,"unaccounted_frames");
        // Count every client transmission in this capture, including data
        // and teardown. A fabricated jump in a SYN counter must not pass.
        std::array<unsigned,5> counts{};
        for(const auto& packet:packets) {
            if(packet.at("op").get_ref<const string&>().starts_with("ARP_"))continue;
            for(unsigned i=0;i<5;++i) {
                const auto& p=services::paths[i];
                if(packet.at("dst")!="192.0.2.20:"+std::to_string(p.port) ||
                   !packet.at("src").get_ref<const string&>().starts_with("192.0.2."+std::to_string(p.ip)+":"))continue;
                const auto& row=rows.at(i);
                if(packet.at("id")==row.at("syn"))
                    require(row.at("counter").at("before")==counts[i],"counter_mismatch");
                ++counts[i];
            }
        }
        return {{"stage",stage},{"rows",rows},{"probes",probes},{"last",last},
                {"bytes",raw.size()},{"sha256",digest(raw)}};
    }
    Json result() const {
        auto r=flow.summary();
        r["change"]=nullptr;
        return r;
    }
    Json handle(const Json& msg) {
        const string kind=msg.at("kind");
        if(kind=="propose") {
            shape(msg,{"kind"});
            offer=flow.proposal(run,uniqueId(),now());
            auto r=result();r["proposal"]=offer;
            return r;
        }
        if(kind=="decline") {
            shape(msg,{"kind","id"});
            require(!offer.is_null() && msg.at("id")==offer.at("id"),"approval_mismatch");
            record({{"kind","halt"},{"reason","operator_declined"}});
            offer=nullptr;
            return result();
        }
        if(kind=="reply") {
            shape(msg,{"kind","result"});
            require(localRelease,"reply_blocked");
            record(msg);localRelease=false;
            return result();
        }
        if(kind=="intent"){
            shape(msg,{"kind","approval","trials"});
            const auto approval=sources.signature(msg.at("approval"));
            require(!offer.is_null() && approval.dump()==Workflow::signedProposal(offer,approval).dump(),"approval_mismatch");
            offer=approval;
            if(now()>=offer.at("until")) {
                record({{"kind","halt"},{"reason","approval_expired"}});
                offer=nullptr;
                return result();
            }
            sampleAfter=offer.at("issued").get<uint64_t>()*1000000;
        } else if(kind=="repair_hold"){
            shape(msg,{"kind","trials"});
            require(!repairTrust.is_null() && !offer.is_null() && flow.state=="contained","operation_blocked");
            sampleAfter=flow.clock*1000000;
        } else if(kind=="release") {
            shape(msg,{"kind"});
            require(localIntent,"release_blocked");
        } else {
            shape(msg,{"kind","trials"});
            require(kind=="verify" && flow.checking(),"verification_blocked");
            sampleAfter=flow.clock*1000000;
        }
        // A failed preflight or contradictory service observation latches
        // this transaction. A malformed/unsigned request never gets here.
        Json src,checks,evidence;
        uint64_t verifiedUs=0;
        try {
            src=current();
            require(src.at("accounting")>flow.sequence && src.at("readback")>flow.observation &&
                    src.at("issued")>=flow.issued,"stale_source");
            if(kind=="release") {
                require(now()<flow.expires,"approval_expired");
                require(now()-flow.intentTime<10,"service_stale");
                require(src.at("role")==flow.ticket.at("from"),"role_changed");
            } else {
                flow.phase(src.at("role"));
                try {checks=proof(msg,src.at("role"),capture(),now());}
                catch(const std::exception&) {throw std::runtime_error("service_unverified");}
            }
            if(!repairTrust.is_null() && ((kind=="intent" && offer.at("operation")!="quarantine") ||
               (kind=="release" && flow.operation!="quarantine"))){
                try{
                    const bool release=kind=="release";
                    const auto& intent=run.at("events").back();
                    const auto& a=release?flow.ticket:offer;
                    const auto& p=release?intent.at("proof"):checks;
                    const auto t=repair::configuration(root,run.at("repairTrust"),sources.pins);
                    evidence=repair::inputs(root);
                    if(release)require(evidence==intent.at("repair"),"repair_evidence_changed");
                    verifiedUs=app::remediation::nowUs();
                    repair::assess(run,t,a,evidence,p,capture(),verifiedUs);
                }catch(const std::exception&){throw std::runtime_error("repair_unverified");}
            }
        } catch(const std::exception& error) {
            string why=error.what();
            if(!nac::label(why))why="invalid_evidence";
            bool suspended=flow.checking() && why=="source_unavailable";
            record({{"kind",suspended?"suspend":"halt"},{"reason",why}});
            offer=nullptr;localIntent=localRelease=false;
            return result();
        }
        if(kind=="release"){
            Json release={{"kind","release"},{"source",src}};
            if(verifiedUs)release["verifiedUs"]=verifiedUs;
            record(release);
            localIntent=false;
            require(now()<flow.expires && now()-flow.intentTime<10 && now()-flow.issued<10,"approval_expired");
            const auto& b=run.at("binding");
            const auto& a=flow.ticket;
            const auto& role=plan.at("mappings").at(a.at("to").get<string>());
            auto r=result();
            r["change"]={{"id",a.at("id")},{"from",a.at("from")},{"to",a.at("to")},{"until",a.at("until")},
                         {"attributes",{{"NAS-Identifier",b.at("nas")},{"NAS-Port",b.at("port")},
                         {"User-Name",b.at("user")},{"Calling-Station-Id",b.at("mac")},
                         {"Acct-Session-Id",b.at("session")},{role.at("attribute").get<string>(),role.at("value")}}}};
            localRelease=true;
            return r;
        }
        Json e={{"kind",kind},{"source",src},{"proof",checks}};
        if(kind=="intent")e["approval"]=msg.at("approval");
        if(verifiedUs){e["verifiedUs"]=verifiedUs;e["repair"]=std::move(evidence);}
        record(e);
        offer=nullptr;localIntent=kind=="intent";localRelease=false;
        return result();
    }
};
} // namespace

int main(int argc,char** argv) {
    using namespace supervised;
    try {
        require(geteuid()!=0 && getuid()==geteuid() && getgid()==getegid(),"Use an ordinary account.");
        bool create=argc>=7 && string(argv[1])=="create";
        int expected=create?7:6;
        require((argc>=expected && argc<=expected+2) && (create || string(argv[1])=="resume"),"Use make approval-lab.");
        const string enrollment=argc>expected?string(argv[expected]):digest("synthetic PR-01 enrollment");
        require(nac::hex64(enrollment),"invalid_enrollment");
        const string repairPin=argc==expected+2?argv[expected+1]:"";
        require(argc!=expected+2 || nac::hex64(repairPin),"invalid_repair_pin");
        journal::File dir(open(argv[2],O_DIRECTORY|O_NOFOLLOW|O_RDONLY|O_CLOEXEC));
        journal::safe(dir.fd,true);
        require(!flock(dir.fd,LOCK_EX|LOCK_NB),"journal_busy");
        const string path="/proc/self/fd/"+std::to_string(dir.fd);
        Sources keys(path,argv[3],argv[4],argv[5]);
        Adapter adapter(path,dir.fd,keys,create,create?SignedFeed::num(parse(argv[6])):0,enrollment,repairPin);
        std::cout<<adapter.result().dump()<<std::endl;
        string line;
        while(journal::next(line)){
            auto result=adapter.handle(parse(line));
            std::cout<<result.dump()<<std::endl;
        }
        return 0;
    }catch(const Json::exception&){
        std::cerr<<"Adapter stopped. Invalid request or evidence.\n";
    }catch(const std::exception& e){
        std::cerr<<"Adapter stopped. "<<e.what()<<'\n';
    }
    return 1;
}

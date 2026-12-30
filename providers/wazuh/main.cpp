// One request from a trusted supervisor, two independently pinned inputs.
// No packet, command channel, role, or access decision is available here.
#include "protocol.hpp"
#include "../../native/signed_feed.hpp"
#include <ctime>
#include <iostream>
#include <sys/resource.h>

namespace provider::wazuh {
using std::to_string;
static Json verify(const string& path,const string& pin) {
    SignedFeed feed;
    feed.configure(path,pin);
    return feed.previousDocument(ConfigFile(path).bytes(true));
}

// The v1 profile only accepts UTC with millisecond precision. Round trip the
// date to reject normalization (e.g. February 30) and malformed timestamps.
static uint64_t alertTime(const string& text,const string& id) {
    require(text.size()==28 && text[19]=='.' && text.substr(23)=="+0000");
    std::tm tm{};
    const char* fmt="%Y-%m-%dT%H:%M:%S";
    require(strptime(text.c_str(),fmt,&tm)==text.c_str()+19);
    auto epoch=timegm(&tm);
    char iso[32];
    require(epoch>0 && strftime(iso,sizeof iso,fmt,&tm)==19 && text.substr(0,19)==iso);
    const auto ms=text.substr(20,3);
    require(ms.find_first_not_of("0123456789")==string::npos);
    auto prefix=to_string(epoch)+".";
    require(nac::label(id) && id.starts_with(prefix) && id.size()>prefix.size() &&
            id.find_first_not_of("0123456789",prefix.size())==string::npos);
    return timeUs(uint64_t(epoch)*1000000+std::stoul(ms)*1000);
}

static Observation map(const Json& cfg,const Json& pin,const string& socketPath,const string& alertPath,
                       uint64_t sequence,const string& challenge) {
    using nac::shape;
    shape(cfg,{"schema","enrollment","managerPin","witnessPin","manager","agent","policySha256","marked","approved"});
    require(cfg.at("schema")=="censorate.wazuh-binding.v1" && cfg.at("enrollment")==pin);
    for(auto k:{"managerPin","witnessPin","marked","approved","policySha256"})require(nac::hex64(cfg.at(k)));
    require(cfg.at("managerPin")!=cfg.at("witnessPin") && cfg.at("managerPin")!=pin.at("issuer") &&
        cfg.at("witnessPin")!=pin.at("issuer") && cfg.at("marked")!=cfg.at("approved"));
    const auto& agent=cfg.at("agent");
    shape(agent,{"name","id","ip"});
    string id=agent.at("id");
    require(id.size()>=3 && id.size()<=8 && id.find_first_not_of("0123456789")==string::npos &&
        id.find_first_not_of('0')!=string::npos && nac::label(agent.at("name")) &&
        socketName(agent.at("ip").get<string>()+":1") && nac::label(cfg.at("manager")));

    const auto bytes=ConfigFile(socketPath).bytes(true);
    SignedFeed witness;
    witness.configure(socketPath,cfg.at("witnessPin"));
    const auto w=witness.previousDocument(bytes);
    shape(w,{"schema","asset","site","source","mac","segment","instance","process","us","inspectedUs",
             "transport","local","remote","imageSha256","challenge","sequence"});
    require(w.at("schema")=="censorate.wazuh-socket.v1" && timeUs(w.at("sequence"))==sequence &&
        w.at("challenge")==challenge && nac::hex64(challenge));
    for(auto key:{"asset","site","source","mac","segment"})require(w.at(key)==pin.at(key));
    const auto us=timeUs(w.at("us")),inspected=timeUs(w.at("inspectedUs"));
    require(inspected>=us && inspected<=micros() && inspected-us<alertUs);

    const auto doc=verify(alertPath,cfg.at("managerPin"));
    shape(doc,{"schema","version","policySha256","alert"});
    require(doc.at("schema")=="censorate.wazuh-alert.v1" && doc.at("version")==version &&
        doc.at("policySha256")==cfg.at("policySha256"));
    const auto& a=doc.at("alert");
    shape(a,{"timestamp","rule","agent","manager","id","full_log","decoder","data","location"});
    const auto expected=event(w,bytes);
    require(a.at("agent")==agent && a.at("manager")==Json{{"name",cfg.at("manager")}} &&
        a.at("location")=="/var/log/censorate.json" && a.at("decoder")==Json{{"name","json"}} &&
        a.at("data")==expected && a.at("full_log")==expected.dump());
    const auto when=alertTime(a.at("timestamp"),a.at("id"));
    // Independent UTC clocks. Never adjust either time or re-date a late event.
    require(when+2000000>=inspected && when<=inspected+8000000);
    const auto& rule=a.at("rule");
    shape(rule,{"id","level","description","firedtimes","mail","groups"});
    require(rule.at("groups")==Json::array({"censorate"}) && rule.at("mail").is_boolean() &&
        rule.at("description").is_string() && rule.at("level").is_number_unsigned());
    timeUs(rule.at("firedtimes"));
    const auto& hash=w.at("imageSha256");
    const bool hit=rule.at("id")=="110201" && rule.at("level")==12 && hash==cfg.at("marked");
    const bool clean=rule.at("id")=="110202" && rule.at("level")==3 && hash==cfg.at("approved");
    require(hit || clean);

    ProcessRef owner{w.at("mac"),w.at("segment"),w.at("process"),w.at("instance")};
    return {{w.at("site"),w.at("source"),w.at("asset")},
        {"socket-"+to_string(sequence),us,owner,w.at("transport"),w.at("local"),w.at("remote")},
        {a.at("id"),when,owner,hit?Verdict::malicious:Verdict::benign,string("Wazuh ")+version,
            rule.at("id"),hash,doc.at("policySha256")}};
}
}

int main(int argc,char** argv) {
    using namespace provider::wazuh;
    try {
        rlimit zero{};
        require(argc==8 && !setrlimit(RLIMIT_CORE,&zero));
        const auto pin=trust(ConfigFile(argv[2]).bytes());
        const auto cfg=parse(ConfigFile(argv[3]).bytes(true));
        const auto sequence=timeUs(parse(argv[6]));
        auto sample=map(cfg,pin,argv[4],argv[5],sequence,argv[7]);
        provider::Publisher publisher(argv[1],argv[2]);
        std::cout<<publisher.publish(sample,sequence,argv[7]);
        return std::cout?0:1;
    } catch(const std::exception&) {
        std::cerr<<"Wazuh evidence missing, invalid, stale or outside enrollment.\n";
        return 1;
    }
}

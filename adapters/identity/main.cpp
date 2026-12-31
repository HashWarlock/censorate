// Source-side Linux publisher. Input files and trust are selected by the
// operator. There is no network, capture, control or third-party SDK here.
#include "../../native/publication.hpp"
#include <sys/resource.h>
#include <iostream>

namespace {
using namespace app;
using nac::require;
constexpr auto maximumSequence=9007199254740991ull;

// Don't let a delayed interim update reinstate a session after revocation,
// movement, missing evidence or expiry, including across restarts. The signed
// output doubles as the previous state under the publication lock.
void reconcile(const Json& prior,Json& next) {
    const uint64_t issued=next.at("issued");
    std::map<string,const Json*> before;
    const bool first=prior.is_null();
    if(first)require(next.at("sequence")==1);
    else {
        require(prior.at("sessions").is_array() && prior.at("sessions").size()<=128);
        SignedFeed::num(prior.at("issued"));
        SignedFeed::num(prior.at("sequence"),maximumSequence);
        for(const auto& row:prior.at("sessions")){
            validateRadiusRow(row,prior.at("issued"),true);
            require(before.emplace(row.at("Acct-Session-Id"),&row).second);
        }
    }
    const bool contiguous=!first && prior.at("sequence").get<uint64_t>()+1==next.at("sequence")
        && issued-prior.at("issued").get<uint64_t>()<30;
    std::set<string> ports,macs,certs;
    for(auto& row:next.at("sessions")){
        const auto& status=row.at("Acct-Status-Type");
        const string id=row.at("Acct-Session-Id");
        const auto found=before.find(id);
        const Json* old=found==before.end()?nullptr:found->second;
        const uint64_t start=row.at("Start-Time");
        bool valid=false;
        if(status=="Start") {
            // A complete snapshot can still carry the last Start. Repeating it
            // cannot change the original facts or extend the event deadline.
            bool repeated=contiguous && old && old->at("Auth-Status")=="verified" && *old==row;
            valid=start==row.at("Event-Timestamp") && (first || start>prior.at("issued") || repeated);
        } else if(status=="Interim-Update" && contiguous && old) {
            valid=old->at("Auth-Status")=="verified" && old->at("Acct-Status-Type")!="Stop" &&
                  old->at("Expires-At")>issued && old->at("Event-Timestamp")<=row.at("Event-Timestamp");
            for(auto key:{"NAS-Port-Id","Calling-Station-Id","Tunnel-Private-Group-Id","Start-Time","Cert-SHA256"})
                valid=valid && old->at(key)==row.at(key);
        }
        if(status!="Stop" && row.at("Expires-At")>issued) {
            require(ports.insert(row.at("NAS-Port-Id")).second && macs.insert(row.at("Calling-Station-Id")).second);
            if(row.at("Cert-Verified")==true)require(certs.insert(row.at("Cert-SHA256")).second);
        }
        if(!valid || row.at("Expires-At")<=issued || issued-row.at("Event-Timestamp").get<uint64_t>()>=30) {
            if(row.at("Auth-Status")!="revoked")row["Auth-Status"]="unknown";
            row["Cert-Verified"]=false;
            row["Cert-SHA256"]=nullptr;
            row["EAP-Type"]="Unknown";
            row["Managed"]=false;
        }
        validateRadiusRow(row,issued,true);
    }
}

Json verified(const string& path,const string& pin,const string& schema,const Json& trust,uint64_t now) {
    SignedFeed source;
    source.configure(path,pin);
    auto doc=publication::snapshot(source.previousDocument(ConfigFile(path).bytes(true)),schema,now);
    for(auto k:{"site","interface","NAS-Identifier"})require(doc.at(k)==trust.at(k));
    return doc;
}
}

int main(int argc,char** argv) {
    if(argc!=6){
        std::cerr<<"Usage: censorate-identity KEY.pem TRUST AUTH.signed ACCOUNTING.signed OUTPUT\n";
        return 2;
    }
    try {
        const rlimit noCore{};
        require(geteuid()!=0 && getuid()==geteuid() && getgid()==getegid() && !setrlimit(RLIMIT_CORE,&noCore));
        umask(0077);
        auto trust=SignedFeed::parse(ConfigFile(argv[2]).bytes(true));
        nac::shape(trust,{"schema","site","interface","NAS-Identifier","authentication","accounting","publisher"});
        require(trust.at("schema")=="censorate.identity-trust.v1");
        const string auth=trust.at("authentication"),acct=trust.at("accounting");
        const Signer signer(argv[1]);
        require(signer.pin==trust.at("publisher").get<string>() && auth!=acct && auth!=signer.pin && acct!=signer.pin);
        const auto now=std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
        const auto assertions=verified(argv[3],auth,"censorate.auth.v1",trust,now);
        auto sessions=verified(argv[4],acct,"censorate.accounting.v1",trust,now);
        auto result=publication::radius(assertions,std::move(sessions));
        publication::publish(argv[5],signer,std::move(result),reconcile);
        std::cout<<"Published censorate.radius.v2 sequence "<<assertions.at("sequence")<<'\n';
        return 0;
    } catch(const std::exception&) {
        std::cerr<<"Identity publication refused. Check signatures, scope, collections, sequence and private storage.\n";
        return 1;
    }
}

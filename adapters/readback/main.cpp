// Linux source publisher. The observer owns the vendor transport. This
// process receives no controller commands, replies or accounting records.
#include "../../native/publication.hpp"
#include "../../native/digest.hpp"
#include "../../controller/profile.hpp"
#include <iostream>
#include <sys/resource.h>

namespace {
using namespace app;
using nac::require;

void checkStream(const Json& previous,Json& next) {
    if(previous.is_null())return;
    SignedFeed::num(previous.at("issued"));
    SignedFeed::num(previous.at("sequence"),9007199254740991ull);
    require(previous.at("target")==next.at("target") &&
            previous.at("targetSha256")==next.at("targetSha256"));
}

Json observation(const string& file,const Json& trust,const Json& plan) {
    SignedFeed observer;
    observer.configure(file,trust.at("observer"));
    auto input=observer.previousDocument(ConfigFile(file).bytes(true));
    const auto now=std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    auto doc=publication::snapshot(std::move(input),"censorate.switch.v1",now);
    for(auto k:{"site","interface","NAS-Identifier"})require(doc.at(k)==trust.at(k));
    require(doc.at("target")==plan.at("target") && trust.at("targetSha256")==plan.at("targetSha256"));
    doc["schema"]="censorate.readback.v1";
    doc["targetSha256"]=plan.at("targetSha256");
    const auto rows=validateReadback(doc,doc.at("issued"));
    std::set<string> values,ids,ports,macs;
    for(const auto& mapping:plan.at("mappings"))values.insert(mapping.at("value"));
    for(const auto& row:rows) {
        require(values.contains(row.at("roleValue").get<string>()) &&
                ids.insert(row.at("id")).second && ports.insert(row.at("port")).second &&
                macs.insert(row.at("mac")).second);
    }
    return doc;
}
}

int main(int argc,char** argv) {
    if(argc!=7){
        std::cerr<<"Usage: censorate-readback KEY.pem TRUST PROFILE TARGET SWITCH.signed OUTPUT\n";
        return 2;
    }
    try {
        const rlimit noCore{};
        require(geteuid()!=0 && getuid()==geteuid() && getgid()==getegid() && !setrlimit(RLIMIT_CORE,&noCore));
        umask(0077);
        const Signer signer(argv[1]);
        const auto trust=SignedFeed::parse(ConfigFile(argv[2]).bytes(true));
        nac::shape(trust,{"schema","site","interface","NAS-Identifier","targetSha256","observer","publisher","identity"});
        require(trust.at("schema")=="censorate.readback-trust.v1" && trust.at("publisher")==signer.pin);
        std::set<string> keys;
        for(auto k:{"observer","publisher","identity"})
            require(nac::hex64(trust.at(k)) && keys.insert(trust.at(k)).second);
        const auto profile=ConfigFile(argv[3]).bytes();
        const auto target=ConfigFile(argv[4]).bytes();
        const auto report=controller::review(profile,&target,digest);
        require(report.at("status")=="compatible");
        auto doc=observation(argv[5],trust,report.at("plan"));
        const auto sequence=doc.at("sequence");
        publication::publish(argv[6],signer,std::move(doc),checkStream);
        std::cout<<"Published censorate.readback.v1 sequence "<<sequence<<'\n';
        return 0;
    }catch(const std::exception&){
        std::cerr<<"Readback refused. Check observer, scope, target, role mappings, freshness and private storage.\n";
        return 1;
    }
}

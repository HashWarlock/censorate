// Standalone Linux reference publisher. Deploy each mode at its own trusted
// source. The viewer, capture helper and MCP never load or invoke this binary.
#include "publication.hpp"
#include "digest.hpp"
#include "../controller/profile.hpp"
#include <sys/resource.h>
#include <iostream>

namespace {
using namespace app;
using nac::require;
constexpr auto usage=
    "censorate-export pin KEY.pem\n"
    "censorate-export radius KEY.pem AUTH ACCOUNTING OUTPUT [--watch]\n"
    "censorate-export readback KEY.pem SWITCH TARGET OUTPUT [--watch]\n";

Json input(const string& file,const string& schema,uint64_t now) {
    return publication::snapshot(SignedFeed::parse(ConfigFile(file).bytes(true)),schema,now);
}
Json radius(const string& authFile,const string& accountingFile,uint64_t now) {
    return publication::radius(input(authFile,"censorate.auth.v1",now),
                               input(accountingFile,"censorate.accounting.v1",now));
}
Json readback(const string& file,const string& inventory,uint64_t now) {
    auto doc=input(file,"censorate.switch.v1",now);
    const auto bytes=ConfigFile(inventory).bytes();
    const auto target=controller::document(bytes,true);
    require(doc.at("target")==target.at("target"),"Observed switch differs from the target inventory.");
    doc["schema"]="censorate.readback.v1";
    doc["targetSha256"]=digest(bytes);
    validateReadback(doc,doc.at("issued"));
    return doc;
}

}

int main(int argc,char** argv) {
    using namespace app;
    try {
        require(geteuid()!=0 && getuid()==geteuid() && getgid()==getegid(),"Use an ordinary account.");
        const rlimit noCore{0,0};
        require(!setrlimit(RLIMIT_CORE,&noCore));
        umask(0077);
        string mode=argc>1?argv[1]:"";
        const bool watch=argc==7 && string_view(argv[6])=="--watch";
        if(mode=="pin" && argc==3) {
            std::cout<<Signer(argv[2]).pin<<'\n';
            return 0;
        }
        if((mode!="radius" && mode!="readback") || (!watch && argc!=6)) {
            std::cerr<<usage;
            return 2;
        }
        Signer key(argv[2]);
        bool failed=false;
        do {
            try {
                auto now=std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
                auto doc=mode=="radius"?radius(argv[3],argv[4],now):readback(argv[3],argv[4],now);
                if(publication::publish(argv[5],key,doc) || failed)
                    std::cout<<doc.at("schema")<<" ready, sequence "<<doc.at("sequence")<<std::endl;
                failed=false;
            } catch(const std::exception&) {
                if(!watch)throw;
                if(!failed)std::cerr<<"Source unavailable or rejected. Check scope, time, sequence and permissions. Retrying.\n";
                failed=true;
            }
            if(watch)std::this_thread::sleep_for(std::chrono::seconds(1));
        } while(watch);
        return 0;
    } catch(const Json::exception&) {
        std::cerr<<"Invalid source fields or JSON.\n";
    } catch(const std::exception& e) {
        std::cerr<<"Cannot publish: "<<e.what()<<'\n';
    }
    return 1;
}

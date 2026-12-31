// Deploy one instance per upstream authority. No API access or signing
// keys are needed by a reviewer. Preserve source times and explicit unknowns.
#include "../../native/inventory.hpp"
#include "../../native/publication.hpp"
#include <iostream>
#include <sys/resource.h>

int main(int argc,char** argv){
    using namespace app;
    using nac::require;
    if(argc!=5 || (string_view(argv[1])!="inventory" && string_view(argv[1])!="posture")){
        std::cerr<<"Usage: censorate-inventory inventory|posture KEY.pem INPUT.json OUTPUT.signed\n";
        return 2;
    }
    try{
        const rlimit noCore{};
        require(geteuid()!=0 && getuid()==geteuid() && getgid()==getegid() && !setrlimit(RLIMIT_CORE,&noCore));
        umask(0077);
        const Signer signer(argv[2]);
        auto doc=SignedFeed::parse(ConfigFile(argv[3]).bytes(true));
        inventory::validate(doc,string_view(argv[1])=="posture");
        const auto at=inventory::now();
        require(doc.at("issued")<=at && at<doc.at("expires"));
        const auto sequence=doc.at("sequence");
        publication::publish(argv[4],signer,std::move(doc));
        std::cout<<"Published "<<argv[1]<<" sequence "<<sequence<<'\n';
        return 0;
    }catch(const std::exception&){
        std::cerr<<"Publication refused. Check scope, schema, bindings, time, sequence and private storage.\n";
        return 1;
    }
}

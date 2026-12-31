// Offline verification only. No private key, command channel or site access.
#include "../../native/remediation.hpp"
#include <iostream>
#include <sys/resource.h>

int main(int argc,char** argv){
    using namespace app;
    if(argc!=5){
        std::cerr<<"Usage: censorate-remediation TRUST REQUEST COMPLETION.signed ENDPOINT.signed\n";
        return 2;
    }
    try{
        const rlimit noCore{};
        nac::require(geteuid()!=0 && getuid()==geteuid() && getgid()==getegid() && !setrlimit(RLIMIT_CORE,&noCore));
        const auto trust=SignedFeed::parse(ConfigFile(argv[1]).bytes(true));
        const auto request=SignedFeed::parse(ConfigFile(argv[2]).bytes(true));
        const auto claim=ConfigFile(argv[3]).bytes(true),report=ConfigFile(argv[4]).bytes(true);
        auto result=remediation::compare(trust,request,claim,report,remediation::nowUs());
        std::cout<<result.dump()<<'\n';
        return result.at("verified")==true?0:3;
    }catch(const std::exception&){
        std::cerr<<"Repair unverified. Check source signatures, session, challenge, policy, times and private storage.\n";
        return 1;
    }
}

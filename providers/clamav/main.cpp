// Optional standalone exporter. This command has no controller connection.
#include "collector.hpp"
#include <iostream>
#include <charconv>
#include <sys/resource.h>

int main(int argc,char** argv) {
    using namespace clam_source;
    try {
        const rlimit limit{};
        require(!setrlimit(RLIMIT_CORE,&limit) && getuid()!=0 && getuid()==geteuid() && getgid()==getegid());
        require(argc==9,"Usage: censorate-clamav KEY.pem TRUST.json POLICY.ndb NIC PID FD SEQUENCE CHALLENGE");
        auto number=[](std::string_view s){
            unsigned v=0;
            auto result=std::from_chars(s.data(),s.data()+s.size(),v);
            require(result.ec==std::errc{} && result.ptr==s.data()+s.size());
            return v;
        };
        Collector source(argv[1],argv[2],argv[3],argv[4]);
        std::cout<<source.observe(number(argv[5]),number(argv[6]),number(argv[7]),argv[8]);
        return std::cout?0:1;
    } catch(const std::exception&) {
        std::cerr<<"Cannot publish endpoint evidence. Check enrollment, scanner, process and socket lifetime.\n";
        return 1;
    }
}

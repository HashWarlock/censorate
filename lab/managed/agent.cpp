// Guest management process. The harness provisions the policy and an
// independently pinned key before boot. No network listener or command shell.
#ifdef CENSORATE_WAZUH
#include "../../providers/wazuh/witness.hpp"
#else
#include "../../providers/collector.hpp"
#endif
#include "../../controller/services.hpp"
#include <iostream>
#include <grp.h>
#include <sys/resource.h>
#include <sys/utsname.h>

int main() {
    using namespace provider;
    using namespace services;
    try {
        rlimit noCore{};
        require(!setrlimit(RLIMIT_CORE,&noCore));
#ifdef CENSORATE_WAZUH
        wazuh::checkVersion();
        wazuh::Witness collector("/key.pem","/trust.json","eth0");
        const string version=wazuh::version;
#else
        Collector collector("/key.pem","/trust.json",string("/policy.")+Scanner::extension,"eth0");
        const string version=Scanner::version();
#endif
        require(!unlink("/key.pem"));
        utsname kernel{};
        require(!uname(&kernel));
        std::cout<<Json{{"linux",kernel.release},{"scanner",version},{"boot",line("/proc/sys/kernel/random/boot_id")}}.dump()<<std::endl;
        unsigned seq=0;
        for(string input;std::getline(std::cin,input);) {
            require(input.size()<=512);
            auto command=nac::endpoint::parse(input);
            int port=command.at("port");
            auto check=command.at("lookup").get<bool>();
            require(port==print || port==fix || port==finance);
            const auto now=timeUs(command.at("us"));
            timespec ts{time_t(now/1000000),long(now%1000000)*1000};
            require(!clock_settime(CLOCK_REALTIME,&ts));
            auto service=std::to_string(port);
            int output[2];
            require(!pipe2(output,O_CLOEXEC));
            auto pid=fork();
            require(pid>=0);
            if(pid==0) {
                if(dup2(output[1],1)!=1 || setgroups(0,nullptr) || setgid(1001) || setuid(1001))_exit(1);
                close(0);close(2);
                const char* path=port==finance?"/app/QueueHelper":"/app/ServiceCheck";
                execl(path,path,service.c_str(),check?"check":"request",nullptr);
                _exit(2);
            }
            close(output[1]);
            string descriptor;
            char c;
            while(read(output[0],&c,1)==1 && c!='\n') {
                require(c>='0' && c<='9' && descriptor.size()<8);
                descriptor+=c;
            }
            require(!descriptor.empty(),"No client socket.");
            Json reply;
            if(port==finance)
                reply["report"]=collector.observe(pid,std::stoul(descriptor),++seq,command.at("challenge"));
            string received;
            while(read(output[0],&c,1)==1) {require(received.size()<1024);received+=c;}
            close(output[0]);
            int status;
            require(waitpid(pid,&status,0)==pid && status==0,"Client failed.");
            if(port==fix && !check && received==expected(1,fix) && !fs::exists("/hold"))
                require(!rename("/app/replacement","/app/QueueHelper"),"Cannot replace test image.");
            reply["received"]=received;
            std::cout<<reply.dump()<<std::endl;
        }
    }catch(const std::exception& e){std::cerr<<"Guest failure: "<<e.what()<<std::endl;}
    return 1;
}

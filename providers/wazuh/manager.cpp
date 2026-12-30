// Export only local, complete Wazuh JSON alerts. Dedicated, short-lived
// manager. Stop on log rotation, excessive input or a changed detection rule.
#include "protocol.hpp"
#include <iostream>
#include <ctime>
#include <sys/resource.h>

int main(int argc,char** argv) {
    using namespace provider::wazuh;
    try {
        rlimit zero{};
        require(argc==2 && !setrlimit(RLIMIT_CORE,&zero));
        checkVersion();
        const Signer signer(argv[1]);
        constexpr auto rules="/var/ossec/etc/rules/censorate.xml";
        const auto policy=digest(ConfigFile(rules).bytes());
        constexpr auto path="/var/ossec/logs/alerts/alerts.json";
        for(int i=0;i<600 && access(path,F_OK)!=0;i++)usleep(100000);
        const ConfigFile file(path);
        // Wazuh hard-links the active log into its dated archive. Pin both
        // names in this single-day lab and stop at a rollover.
        const auto now=time(nullptr);
        char archive[128];
        require(strftime(archive,sizeof archive,
            "/var/ossec/logs/alerts/%Y/%b/ossec-alerts-%d.json",gmtime(&now)));
        string line;
        off_t offset=0;
        char block[4096];
        for(;;) {
            struct stat log{},current{},dated{};
            require(!fstat(file.fd,&log) && !lstat(path,&current) && S_ISREG(log.st_mode) &&
                log.st_uid==990 && !(log.st_mode&0022) && log.st_nlink==2 &&
                !lstat(archive,&dated) && log.st_dev==dated.st_dev && log.st_ino==dated.st_ino &&
                log.st_dev==current.st_dev && log.st_ino==current.st_ino &&
                log.st_size>=offset && log.st_size<=off_t(nac::max_file));
            auto n=read(file.fd,block,sizeof block);
            require(n>=0);
            if(!n){usleep(50000);continue;}
            offset+=n;
            for(int i=0;i<n;i++) {
                if(block[i]!='\n'){
                    require(line.size()<8192);
                    line+=block[i];
                    continue;
                }
                const auto alert=parse(line);
                line.clear();
                const auto& id=alert.at("rule").at("id");
                if(id!="110201" && id!="110202")continue;
                require(digest(ConfigFile(rules).bytes())==policy);
                const Json doc={{"schema","censorate.wazuh-alert.v1"},{"version",version},
                                {"policySha256",policy},{"alert",alert}};
                // One JSON string per line on the private management channel.
                std::cout<<Json(signer.sign(doc.dump())).dump()<<std::endl;
                require(bool(std::cout));
            }
        }
    }catch(const std::exception&){std::cerr<<"Wazuh manager export stopped.\n";return 1;}
}

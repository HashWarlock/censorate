#pragma once
// Produce a signed, independent socket witness and a minimal Wazuh log event.
// Neither record contains a verdict or a proposed network operation.
#include "../observer.hpp"

#include "protocol.hpp"

namespace provider::wazuh {
class Witness {
    Signer signer;
    LinuxObserver observer;
    const Json scope;
public:
    Witness(const string& key,const string& enrollment,const string& nic):
        signer(key),observer(nic),scope(trust(ConfigFile(enrollment).bytes())) {
        require(scope.at("issuer")==signer.pin && scope.at("mac")==observer.sender() && scope.at("segment")=="untagged");
    }
    string observe(unsigned pid,unsigned fd,uint64_t sequence,const string& challenge) {
        require(nac::hex64(challenge));
        const auto [c,hash,when]=observer.sample(pid,fd,sequence,[](const string&){});
        Json doc={{"schema","censorate.wazuh-socket.v1"},{"asset",scope.at("asset")},{"site",scope.at("site")},
            {"source",scope.at("source")},{"mac",c.owner.mac},{"segment",c.owner.segment},
            {"instance",c.owner.instance},{"process",c.owner.process},{"us",c.us},{"inspectedUs",when},
            {"transport",c.transport},{"local",c.local},{"remote",c.remote},{"imageSha256",hash},
            {"challenge",challenge},{"sequence",sequence}};
        auto bytes=signer.sign(doc.dump());
        const auto line=event(doc,bytes).dump()+"\n";
        const int log=open("/var/log/censorate.json",O_WRONLY|O_APPEND|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
        struct stat info{};
        require(log>=0);
        bool ok=!fstat(log,&info) && S_ISREG(info.st_mode) && info.st_uid==geteuid() && info.st_nlink==1 &&
            !(info.st_mode&022) && write(log,line.data(),line.size())==ssize_t(line.size());
        require(close(log)==0 && ok,"Cannot record Wazuh image event.");
        return bytes;
    }
};
}

#pragma once
// The two local scanners evaluate the image during the ownership check.
#include "observer.hpp"
#include "scanner.hpp"

namespace provider {
class Collector {
    Publisher publisher;
    LinuxObserver observer;
    Scanner scanner;
public:
    Collector(const string& key,const string& trustFile,const string& db,const string& nic):
        publisher(key,trustFile),observer(nic),scanner(db) {
        publisher.checkSender(observer.sender(),"untagged");
        require(nac::label(scanner.engine()) && nac::hex64(scanner.policy));
    }
    string observe(unsigned pid,unsigned fd,uint64_t sequence,const string& challenge) {
        require(nac::hex64(challenge));
        std::optional<string> hit;
        const auto sample=observer.sample(pid,fd,sequence,[&](const string& bytes){hit=scanner.match(bytes);});
        return publisher.publish({publisher.scope(),sample.socket,
            {"scan-"+to_string(sequence),sample.inspectedUs,sample.socket.owner,hit?Verdict::malicious:Verdict::benign,
             scanner.engine(),hit.value_or("No match"),sample.imageSha256,scanner.policy}},sequence,challenge);
    }
};
}

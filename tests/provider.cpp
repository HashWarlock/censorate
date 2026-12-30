// Synthetic independent adapter. No Linux collector, scanner, external service
// or packet input. Only the harness provisions the temporary key and request.
#include "../providers/evidence.hpp"
#include "../native/digest.hpp"
#include <iostream>

namespace {
using namespace provider;
// Example mapping from an already authenticated source. Unknown event types,
// incomplete inspection and ambiguous process ownership must stop publication.
Observation example(uint64_t when) {
    ProcessRef client{"02:00:00:00:00:0a","untagged","Lab Client","client-17"};
    return {{"Lab","Example sensor","dddddddddddddddddddddddddddddddd"},
        {"socket-17",when,client,"TCP","192.0.2.10:58313","192.0.2.20:443"},
        {"exercise-1",when+3000,client,Verdict::malicious,"Example engine 1","Lab marker",
         app::digest("synthetic executable"),app::digest("synthetic policy")}};
}
}

int main(int argc,char** argv) {
    if(argc!=4)return 2;
    try {
        provider::Publisher publisher(argv[1],argv[2]);
        const std::string challenge=argv[3];
        auto sample=example(provider::micros()-1000000);
        auto reject=[&](auto edit,uint64_t seq=1){
            auto changed=sample;
            edit(changed);
            try {publisher.publish(changed,seq,challenge);}
            catch(const std::exception&){return;}
            throw app::Error("Invalid sample was signed.");
        };
        reject([](auto& s){s.scope.site="Other";});
        reject([](auto& s){s.scope.source="Other";});
        reject([](auto& s){s.scope.asset=std::string(32,'e');});
        reject([](auto& s){s.connection.owner.segment=s.detection.owner.segment="20";});
        reject([](auto& s){s.connection.owner.mac=s.detection.owner.mac="02:00:00:00:00:0b";});
        reject([](auto& s){s.connection.owner.instance="recycled";});
        reject([](auto& s){s.detection.owner.process="Other";});
        reject([](auto& s){s.detection.id=s.connection.id;});
        reject([](auto& s){s.connection.remote.clear();});
        reject([](auto& s){s.connection.transport="UDP";});
        reject([](auto& s){s.connection.us-=nac::endpoint::alertUs;});
        reject([](auto& s){s.detection.us+=nac::endpoint::alertUs;});
        reject([](auto& s){s.detection.verdict=provider::Verdict::unknown;});
        reject([](auto& s){s.detection.imageSha256.clear();});
        reject([](auto& s){s.detection.policySha256=std::string(64,'0');});
        reject([](auto& s){s.detection.engine="";});
        reject([](auto& s){s.detection.rule="unsafe/label";});
        reject([](auto&){},0);
        reject([](auto&){},9007199254740992ull);

        // Failed attempts do not consume the sequence. One activated sensor
        // may make several observations for a single supervisor challenge.
        auto alarm=publisher.publish(sample,1,challenge);
        reject([](auto&){});
        sample.detection.verdict=provider::Verdict::suspicious;
        auto lead=publisher.publish(sample,2,challenge);
        reject([](auto&){},1);
        sample.detection.verdict=provider::Verdict::benign;
        sample.detection.rule="No match";
        auto clean=publisher.publish(sample,3,challenge);
        std::cout<<app::Json::array({alarm,lead,clean}).dump()<<'\n';
    } catch(const std::exception& e) {
        std::cerr<<e.what()<<'\n';
        return 1;
    }
}

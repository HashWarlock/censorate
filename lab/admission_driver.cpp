// Test-only bridge to the same isolated exercise used by the WASI viewer.
// Inputs are decoder rows from the packaged fixture. No operator-supplied
// audit or condition can select a host, command, policy or role.
#include "../native/admission.hpp"
#include <iostream>

int main(int argc,char** argv) {
    using namespace nac;
    try {
        admission::Evidence evidence;
        string line;
        while(std::getline(std::cin,line)) {
            auto p=Json::parse(line);
            evidence.observe(Json::array({p.at("id"),p.at("us"),p.at("observation"),
                                          p.at("op"),false,p.at("related")}));
        }
        require(argc==1 || (argc==2 && string(argv[1])=="--recovery"));
        const Json steps=argc==1
            ? Json{"approve","apply","read","restore","read","approve_join","join","withdraw","reconnect"}
            : Json{"approve","timeout","reconcile","fail_restore","reconcile","restore","read"};
        std::cout<<admission::Exercise().run(evidence,string(32,'a'),steps).dump()<<'\n';
    } catch(const std::exception&) {
        std::cerr<<"Admission test driver needs the seven packaged frames.\n";
        return 1;
    }
}

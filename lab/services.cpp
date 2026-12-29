// Development helper only. Communicates exclusively over standard I/O.
#include "services.hpp"
#include <iostream>

int main() {
    using namespace services;
    Applications apps;
    Exercise run;
    try {
        for(string line;std::getline(std::cin,line);) {
            require(line.size()<=65536,"Fixture input too large.");
            auto input=Json::parse(line);
            auto kind=input.at("kind");
            Json out;
            if(kind=="requests")out=run.requests();
            else if(kind=="serve")out=apps.serve(input.at("port"),input.at("bytes"));
            else if(kind=="check")out=run.check(input);
            else throw std::runtime_error("Unsupported service operation.");
            std::cout<<out.dump()<<std::endl;
        }
        require(run.phase==4 && apps.jobs==2 && apps.completed==receipt,"Incomplete application run.");
    } catch(const std::exception& e) {
        std::cerr<<"Inconclusive application evidence. "<<e.what()<<'\n';
        return 1;
    }
}

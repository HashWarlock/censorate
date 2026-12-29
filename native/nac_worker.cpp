// One bounded request per isolated WASI invocation. No file or network APIs.
#include "nac.hpp"
#include <cstdio>

int main() {
    using namespace nac;
    try {
        char line[16384];
        string input;
        while(std::fgets(line,sizeof line,stdin)) {
            input+=line;
            require(input.size()<=max_file+4096);
            if(input.back()=='\n') break;
        }
        auto request=Json::parse(input,[](int depth,Json::parse_event_t,Json&){require(depth<10);return true;});
        Inventory inventory;
        while(std::fgets(line,sizeof line,stdin)) {
            const auto p=Json::parse(line);
            inventory.observe(p[0],p[1],p[2],p[3],p[4]);
        }
        auto result=inventory.evaluate(request.at("registry"),request.at("session"),request.at("idleUs"));
        std::puts(result.dump().c_str());
    } catch(const Json::exception&) {
        std::puts("{\"error\":\"Invalid workspace format.\"}");
    } catch(const std::exception& e) {
        std::puts(Json{{"error",e.what()}}.dump().c_str());
    }
}

// One bounded request per isolated WASI invocation. No file or network APIs.
#include "admission.hpp"
#include <cstdio>

int main() {
    using namespace nac;
    try {
        char line[16384];
        string input;
        while(std::fgets(line,sizeof line,stdin)) {
            input+=line;
            require(input.size()<=max_file+131072);
            if(input.back()=='\n') break;
        }
        auto request=Json::parse(input,[](int depth,Json::parse_event_t,Json&){require(depth<10);return true;});
        if(request.contains("exercise")) {
            shape(request,{"exercise","captureId"});
            admission::Evidence evidence;
            while(std::fgets(line,sizeof line,stdin))evidence.observe(Json::parse(line));
            auto report=admission::Exercise().run(evidence,request.at("captureId"),request.at("exercise"));
            std::puts(report.dump().c_str());
            return 0;
        }
        Inventory inventory;
        while(std::fgets(line,sizeof line,stdin)) {
            const auto p=Json::parse(line);
            inventory.observe(p[0],p[1],p[2],p[3],p[4],p[5]);
        }
        auto result=inventory.evaluate(request.at("registry"),request.at("session"),request.at("idleUs"));
        if(request.contains("feed") && !request.at("feed").is_null())
            result["review"]=compare(request.at("registry"),result,request.at("feed"));
        std::puts(result.dump().c_str());
    } catch(const Json::exception&) {
        std::puts("{\"error\":\"Invalid workspace format.\"}");
    } catch(const std::exception& e) {
        std::puts(Json{{"error",e.what()}}.dump().c_str());
    }
}

// One bounded request per isolated WASI invocation. No file or network APIs.
#include "admission.hpp"
#include "endpoint_source.hpp"
#include "../controller/profile.hpp"
#include "../controller/recovery.hpp"
#include <ftl/sha256.h>
#include <cstdio>

int main() {
    using namespace nac;
    try {
        char line[16384];
        string input;
        while(std::fgets(line,sizeof line,stdin)) {
            input+=line;
            require(input.size()<=4*max_file);
            if(input.back()=='\n') break;
        }
        auto request=Json::parse(input,[](int depth,Json::parse_event_t,Json&){require(depth<10);return true;});
        if(!request.contains("endpoint"))require(input.size()<=max_file+131072);
        if(request.contains("recovery")) {
            shape(request,{"recovery"});
            try {
                const auto review=recovery::review(request.at("recovery").get<string>(),
                    [](const string& bytes) -> string {return ftl::sha256_hex(bytes);});
                std::puts(review.dump().c_str());
            } catch(const std::exception&) {
                std::puts(R"({"error":"Invalid recovery journal."})");
            }
            return 0;
        }
        if(request.contains("controller")) {
            shape(request,{"controller","target"});
            const string raw=request.at("controller");
            const auto& target=request.at("target");
            string record=target.is_null()?string():target.get<string>();
            auto result=controller::review(raw,target.is_null()?nullptr:&record,
                [](const string& bytes) -> string {return ftl::sha256_hex(bytes);});
            std::puts(result.dump().c_str());
            return 0;
        }
        if(request.contains("exercise")) {
            shape(request,{"exercise","captureId"});
            admission::Evidence evidence;
            while(std::fgets(line,sizeof line,stdin))evidence.observe(Json::parse(line));
            auto report=admission::Exercise().run(evidence,request.at("captureId"),request.at("exercise"));
            std::puts(report.dump().c_str());
            return 0;
        }
        if(request.contains("endpoint")){
            Json doc,signedReport;
            if(request.contains("trust")){
                shape(request,{"endpoint","liveNow","loss","unknownLoss","registry","trust"});
                auto pin=endpoint::trust(request.at("trust"));
                signedReport=endpoint::parse(request.at("endpoint"));
                doc=endpoint::verifiedReport(signedReport,pin,request.at("registry"),request.at("liveNow"));
            }else {
                shape(request,{"endpoint","liveNow","loss","unknownLoss","registry"});
                doc=endpoint::batch(request.at("endpoint"));
            }
            Inventory devices;
            endpoint::Correlator matcher;
            while(std::fgets(line,sizeof line,stdin)){
                const auto p=Json::parse(line);
                devices.observe(p.at(0),p.at(1),p.at(2),p.at(3),p.at(4));
                matcher.observe(p.at(0),p.at(1),p.at(2),p.at(3),p.at(4),p.at(5),p.at(6),p.at(7));
            }
            auto report=matcher.review(doc,devices.evaluate(request.at("registry")),request.at("liveNow"),request.at("loss"),request.at("unknownLoss"));
            if(!signedReport.is_null())endpoint::provenance(report,signedReport);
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

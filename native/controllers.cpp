// File access is an operator-only native boundary. Never accept a device
// address, credential, command, capture, MCP argument or controller URL.
#include "registry.hpp"
#include "../controller/profile.hpp"
#include "../controller/recovery.hpp"
#include <iostream>
#include "segmentation.hpp"

namespace app {
namespace {
string bundled(const string& relative) {
#ifdef _WIN32
    const auto path=utf8((root/relative).c_str());
#else
    const auto path=(root/relative).string();
#endif
    return ConfigFile(path).bytes();
}
} // namespace

Json controller_check(const string& profile,const string& target) {
    const auto raw=ConfigFile(profile).bytes();
    const auto expected=target.empty()?string():ConfigFile(target).bytes();
    return controller::review(raw,target.empty()?nullptr:&expected,digest);
}

// Only the reviewed example list is bundled. Custom files remain private to
// the caller and never become part of the local viewer or its search path.
Json controller_examples() {
    auto list=controller::parse(bundled("profiles/catalog.json"));
    controller::check(list.is_array() && !list.empty() && list.size()<=32,"Invalid controller catalog.");
    Json result=Json::array();
    std::set<string> ids;
    for(const auto& entry:list) {
        const string id=entry;
        controller::check(controller::token(id,"abcdefghijklmnopqrstuvwxyz0123456789-",48) &&
                          ids.insert(id).second,"Invalid controller catalog entry.");
        auto raw=bundled("profiles/"+id+".v1.json");
        auto expected=bundled("profiles/targets/"+id+".json");
        auto report=controller::review(raw,&expected,digest);
        controller::check(report.at("profile").at("id")==id && report.at("status")=="compatible",
                          "Bundled controller profile failed its target check.");
        result.push_back({{"id",id},{"raw",std::move(raw)},{"expected",std::move(expected)}});
    }
    return result;
}

Segmentation segmentation_check(const string& path) {
    try {return seg::load(path);}
    catch(const std::exception&){throw Error("Invalid or incomplete service evidence. Check the report, journal and PCAP.");}
}

Json recovery_check(const string& path) {
    try { return recovery::review(ConfigFile(path).bytes(),digest); }
    catch(const std::exception&) {throw Error("Invalid or unreadable recovery journal.");}
}

int controllers(int argc,char** argv) {
    Json result;
    if(argc==4 && string_view(argv[2])=="recovery" && *argv[3]) {
        result=recovery_check(argv[3]);
    } else if(argc==4 && string_view(argv[2])=="segmentation" && *argv[3]) {
        result=segmentation_check(argv[3]).report;
    } else if (argc==3 && string_view(argv[2])=="list") {
        result=Json::array();
        for(const auto& pair:controller_examples()) {
            const auto profile=controller::document(pair.at("raw"),false);
            result.push_back({{"id",profile.at("id")},{"revision",profile.at("revision")},
                {"target",profile.at("target")},{"driver",profile.at("driver")},
                {"sha256",digest(pair.at("raw"))},{"labOnly",true},{"hardwareVerified",false}});
        }
    } else if (argc==4 && string_view(argv[2])=="inspect" && *argv[3]) {
        result=controller_check(argv[3],{});
    } else if (argc==5 && string_view(argv[2])=="check" && *argv[3] && *argv[4]) {
        result=controller_check(argv[3],argv[4]);
    } else {
        throw Error("Use controllers list, controllers inspect PROFILE, controllers check PROFILE TARGET, controllers recovery FILE or controllers segmentation DIR.");
    }
    std::cout<<result.dump(2)<<'\n';
    return result.is_object() && (result.value("status","")=="blocked" || result.value("attention",false)) ? 2 : 0;
}
} // namespace app

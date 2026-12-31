// Offline development tool. Metadata can describe a reviewed interface, but
// cannot add drivers, supply executable paths or promote a device to trusted.
#include "../controller/profile.hpp"
#include "../native/digest.hpp"
#include "../native/registry.hpp"
#include <iostream>
#include <map>

namespace {
using namespace controller;
struct Driver {
    string family, contract, scope;
    std::set<string> capabilities;
};
const std::map<string,Driver> drivers={
    {"linux-scanner.v1",{"endpoint","censorate.endpoint-report.v1","lab",
        {"socketOwner","imageVerdict","signedReport"}}},
    {"managed-alert.v1",{"endpoint","censorate.endpoint-report.v1","lab",
        {"authenticatedAlert","socketWitness","imageVerdict","signedReport"}}},
    {"auth-accounting.v1",{"identity","censorate.radius.v2","reference-exporter",
        {"reconcileSessions","signedIdentity"}}},
    {"signed-auth-accounting.v1",{"identity","censorate.radius.v2","authenticated-publisher",
        {"verifyAuthentication","verifyAccounting","reconcileSessions","trackContinuity","signedIdentity"}}},
    {"switch-snapshot.v1",{"readback","censorate.readback.v1","reference-exporter",
        {"observeSessionRole","signedReadback"}}},
    {"signed-switch-snapshot.v1",{"readback","censorate.readback.v1","authenticated-publisher",
        {"verifyObserver","pinInventory","observeSessionRole","signedReadback"}}},
    {"asset-register.v1",{"inventory","censorate.inventory.v1","reference-exporter",
        {"assetBinding","lifecycle","signedInventory"}}},
    {"device-posture.v1",{"management","censorate.posture.v1","reference-exporter",
        {"assetBinding","managementState","complianceState","signedPosture"}}},
    {"signed-remediation.v1",{"remediation","censorate.remediation-review.v1","local-verifier",
        {"verifyCompletion","verifyEndpoint","bindSession","compareImage"}}},
    {"radius-role.v1",{"controller","censorate.plan.v1","offline-planner",
        {std::begin(capabilities),std::end(capabilities)}}}
};

Json read(const string& path) { return parse(app::ConfigFile(path).bytes()); }
Json binding(Json item) {
    fields(item,{"id","revision","family","driver","contract","capabilities"});
    validateId(item);
    const auto driver=drivers.find(item.at("driver").get<string>());
    check(driver!=drivers.end(),"Unknown driver.");
    const auto& spec=driver->second;
    check(item.at("family")==spec.family && item.at("contract")==spec.contract,
          "Driver family or contract mismatch.");
    auto required=spec.capabilities;
    const auto& caps=item.at("capabilities");
    check(caps.is_array(),"Expected a capability list.");
    for(const auto& cap:caps)
        check(required.erase(cap.get<string>())==1,"Unknown or duplicate capability.");
    check(required.empty(),"Missing required capability.");
    item["scope"]=spec.scope;
    return item;
}

Json profile(const string& path,const string& target) {
    const auto inventory=app::ConfigFile(target).bytes();
    auto report=review(app::ConfigFile(path).bytes(),&inventory,app::digest);
    check(report.at("status")=="compatible","Profile blocked. Run censorate controllers check for details.");
    const auto& plan=report.at("plan");
    const auto driver=drivers.find(plan.at("driver").get<string>());
    check(driver!=drivers.end() && driver->second.family=="controller" &&
          plan.at("schema")==driver->second.contract,"Unexpected planner contract.");
    return plan;
}

Json catalog(const string& path) {
    const auto doc=read(path);
    fields(doc,{"schema","adapters"});
    check(doc.at("schema")=="censorate.adapters.v1","Unsupported catalog version.");
    const auto& rows=doc.at("adapters");
    check(rows.is_array() && rows.size()<=64,"Expected at most 64 adapters.");
    std::set<string> ids,seen;
    Json result=Json::array();
    for(const auto& row:rows) {
        auto item=binding(row);
        check(ids.insert(item.at("id")).second,"Duplicate adapter ID.");
        seen.insert(item.at("driver"));
        result.push_back(std::move(item));
    }
    check(seen.size()==drivers.size(),"Missing required driver coverage.");
    return result;
}

Json plans() {
    // Use the same controller index and exact, independently pinned targets
    // as the existing lab. Only a validated identifier can enter a filename.
    const auto names=read("profiles/catalog.json");
    check(names.is_array() && !names.empty() && names.size()<=64,"Invalid controller index.");
    std::set<string> ids;
    Json result=Json::array();
    for(const auto& value:names) {
        validateId({{"id",value},{"revision",1u}});
        const string id=value;
        check(ids.insert(id).second,"Duplicate controller profile.");
        auto plan=profile("profiles/"+id+".v1.json","profiles/targets/"+id+".json");
        check(plan.at("profile")==id,"Profile index does not match profile ID.");
        result.push_back(std::move(plan));
    }
    return result;
}
}

int main(int argc,char** argv) {
    try {
        Json result={{"schema","censorate.adapter-review.v1"},{"enforced",false},{"hardwareVerified",false}};
        if((argc==2 || argc==3) && string(argv[1])=="check") {
            result["adapters"]=catalog(argc==3?argv[2]:"adapters/catalog.v1.json");
            result["plans"]=plans();
        } else if(argc==3 && string(argv[1])=="inspect") {
            result["candidate"]=binding(read(argv[2]));
        } else if(argc==4 && string(argv[1])=="inspect") {
            result["plan"]=profile(argv[2],argv[3]);
        } else {
            std::cerr<<"Usage: censorate-adapters check [CATALOG] | inspect BINDING | inspect PROFILE TARGET\n";
            return 2;
        }
        std::cout<<result.dump(2)<<'\n';
        return 0;
    } catch(const Json::exception&) {
        std::cerr<<"Invalid adapter JSON or value type.\n";
    } catch(const std::exception& e) {
        std::cerr<<e.what()<<'\n';
    }
    return 1;
}

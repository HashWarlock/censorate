// Offline compiler for reviewed session-role operations. No transport, site
// credentials, packet inputs, shell commands or production authorization.
#include <nlohmann/json.hpp>
#include <algorithm>
#include <array>
#include <fstream>
#include <iostream>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using Json = nlohmann::json;
using std::string;

void check(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}
void fields(const Json& obj, std::initializer_list<const char*> names) {
    check(obj.is_object() && obj.size()==names.size(), "Unexpected profile structure.");
    for (auto key : names) check(obj.contains(key), "Missing required field.");
}
bool token(const string& value, const string& alphabet, size_t limit) {
    return !value.empty() && value.size()<=limit && value.find_first_not_of(alphabet)==string::npos;
}

Json load(const char* file) {
    std::ifstream in(file, std::ios::binary);
    std::array<char,16385> data;
    in.read(data.data(),data.size());
    check(in.eof() && in.gcount()>0 && !in.bad(), "Expected a profile of 1 to 16384 bytes.");
    check(std::find(data.begin(),data.begin()+in.gcount(),'\0')==data.begin()+in.gcount(),"Invalid profile byte.");
    std::vector<std::set<string>> keys;
    return Json::parse(data.begin(),data.begin()+in.gcount(),
        [&](int depth,Json::parse_event_t t,Json& value) {
            check(depth<=4,"Profile nesting too deep.");
            if (t==Json::parse_event_t::object_start) keys.emplace_back();
            if (t==Json::parse_event_t::key)
                check(keys.back().insert(value.get<string>()).second,"Duplicate profile key.");
            if (t==Json::parse_event_t::object_end) keys.pop_back();
            return true;
        });
}

Json compile(const Json& profile, const Json& inventory) {
    fields(profile,{"schema","id","revision","target","driver","capabilities","roleAttribute","roles"});
    check(profile.at("schema")=="censorate.controller.v1" && profile.at("driver")=="radius-role.v1",
          "Unsupported profile schema or driver.");
    const string lower="abcdefghijklmnopqrstuvwxyz0123456789";
    const string letters=lower+"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const string id=profile.at("id");
    const auto& revision=profile.at("revision");
    check(token(id,lower+"-",48) && id.front()!='-' && revision.is_number_unsigned() &&
          revision>0 && revision<=1000000,"Invalid profile identity or revision.");
    const auto& target=profile.at("target");
    check(target==inventory,"Device subtype, vendor, model or software does not match.");
    for (const auto& val:target)
        check(token(val,letters+" ._-",64),"Invalid target label.");
    const auto& caps=profile.at("capabilities");
    fields(caps,{"authorizeJoin","changeSession","readSessionRole","restorePriorRole"});
    for (const auto& value:caps)
        check(value.is_boolean() && value==true,"Incomplete capabilities for the reversible admission exercise.");
    // Only a fixed standard string or a typed RADIUS vendor string. For a
    // custom attribute, generate the dictionary symbol from bounded integers.
    // No user-chosen protocol keyword or template enters a command.
    const auto& attr=profile.at("roleAttribute");
    string attribute;
    if (attr=="Filter-Id") {
        attribute="Filter-Id";
    } else {
        fields(attr,{"enterprise","type"});
        const auto& pen=attr.at("enterprise");
        const auto& type=attr.at("type");
        check(pen.is_number_unsigned() && pen>0 && pen<=0xffffff &&
              type.is_number_unsigned() && type>0 && type<=255,"Invalid RADIUS vendor string.");
        attribute="LabV"+pen.dump()+"-Role-"+type.dump();
    }
    const auto& roles=profile.at("roles");
    check(roles.is_object() && roles.size()<=32 && roles.contains("Onboarding") && roles.contains("Print only"),
          "Missing or excessive role mappings.");
    std::set<string> values;
    Json mappings=Json::object();
    for (const auto& [role,val]:roles.items()) {
        const string name=val;
        check(token(role,letters+" ._-",48) && token(name,letters+"_-.",63) && letters.find(name[0])!=string::npos,
              "Invalid canonical role or protocol value.");
        check(values.insert(name).second,"Ambiguous role mapping.");
        mappings[role]={{"attribute",attribute},{"value",name}};
    }
    return {{"schema","censorate.plan.v1"},{"labOnly",true},{"profile",id},{"revision",revision},
            {"target",target},{"driver",profile.at("driver")},{"roleAttribute",attr},{"mappings",mappings},
            {"join","Access-Accept"},{"change","CoA-Request"},{"rollback","restore-prior"},
            {"selectors",{"NAS-Identifier","User-Name","Acct-Session-Id","NAS-Port","Calling-Station-Id"}}};
}
}

int main(int argc,char** argv) {
    if (argc!=5) {
        std::cerr<<"Usage: censorate-plan PROFILE VENDOR MODEL SOFTWARE\n";
        return 2;
    }
    try {
        const Json target={{"subtype","wired-access-switch"},{"vendor",argv[2]},
                           {"model",argv[3]},{"software",argv[4]}};
        std::cout<<compile(load(argv[1]),target).dump(2)<<'\n';
        return 0;
    } catch (const Json::exception&) {
        std::cerr<<"Invalid profile JSON or value type.\n";
    } catch (const std::exception& error) {
        std::cerr<<error.what()<<'\n';
    }
    return 1;
}

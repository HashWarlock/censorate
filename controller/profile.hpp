#pragma once
// Shared, offline controller contract. No transport, device or file access.
#include <nlohmann/json.hpp>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

namespace controller {
using Json = nlohmann::json;
using std::string;
constexpr size_t maxBytes = 16384;
constexpr const char* capabilities[] = {"authorizeJoin","changeSession","readSessionRole","restorePriorRole"};
constexpr const char* identity[] = {"subtype","vendor","model","software"};

inline void check(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}
inline void fields(const Json& obj, std::initializer_list<const char*> names) {
    check(obj.is_object() && obj.size()==names.size(), "Unexpected or missing fields.");
    for (auto key : names) check(obj.contains(key), "Missing required field.");
}
inline Json parse(const string& raw) {
    check(!raw.empty() && raw.size()<=maxBytes && raw.find('\0')==string::npos,
          "Use a UTF-8 JSON file of 1 to 16384 bytes without NULs.");
    std::vector<std::set<string>> keys;
    return Json::parse(raw,[&](int depth,Json::parse_event_t t,Json& value) {
        check(depth<=4,"JSON nesting too deep.");
        if (t==Json::parse_event_t::object_start) keys.emplace_back();
        if (t==Json::parse_event_t::key)
            check(keys.back().insert(value.get<string>()).second,"Duplicate JSON key.");
        if (t==Json::parse_event_t::object_end) keys.pop_back();
        return true;
    });
}
inline bool token(const string& value, const string& alphabet, size_t limit) {
    return !value.empty() && value.size()<=limit && value.find_first_not_of(alphabet)==string::npos;
}
inline bool label(const string& s, size_t limit) {
    return token(s,"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 ._-",limit)
        && s.front()!=' ' && s.back()!=' ';
}
inline void validateId(const Json& p) {
    const string id=p.at("id");
    const auto& revision=p.at("revision");
    check(token(id,"abcdefghijklmnopqrstuvwxyz0123456789-",48) && id.front()!='-' &&
          revision.is_number_unsigned() && revision>0 && revision<=1000000,
          "Invalid profile identity or revision.");
}
inline string attributeName(const Json& attr) {
    if (attr=="Filter-Id") return "Filter-Id";
    fields(attr,{"enterprise","type"});
    const auto& pen=attr.at("enterprise");
    const auto& type=attr.at("type");
    check(pen.is_number_unsigned() && pen>0 && pen<=0xffffff &&
          type.is_number_unsigned() && type>0 && type<=255,"Invalid RADIUS vendor string.");
    return "LabV"+pen.dump()+"-Role-"+type.dump();
}
inline void validate(const Json& p, bool inventory) {
    if (inventory) {
        fields(p,{"schema","profile","target","capabilities","roleAttribute","roles","priorRole","requestedRole"});
        check(p.at("schema")=="censorate.target.v1","Unsupported target schema.");
        const auto& pin=p.at("profile");
        fields(pin,{"id","revision","sha256"});
        validateId(pin);
        const string sha=pin.at("sha256");
        check(sha.size()==64 && token(sha,"0123456789abcdef",64),"Expected a lowercase SHA-256 pin.");
        check(label(p.at("priorRole"),48) && label(p.at("requestedRole"),48),"Invalid requested or prior role.");
    } else {
        fields(p,{"schema","id","revision","target","driver","capabilities","roleAttribute","roles"});
        check(p.at("schema")=="censorate.controller.v1","Unsupported controller profile schema.");
        check(p.at("driver")=="radius-role.v1","Unsupported driver. Expected radius-role.v1.");
        validateId(p);
        check(p.at("target").at("subtype")=="wired-access-switch","Unsupported controller subtype.");
    }
    const auto& target=p.at("target");
    fields(target,{"subtype","vendor","model","software"});
    for (const auto& value:target) check(label(value,64),"Invalid target label.");
    const auto& caps=p.at("capabilities");
    check(caps.is_object() && caps.size()==4,"Expected exactly four capabilities.");
    for (auto key:capabilities)
        check(caps.contains(key) && caps.at(key).is_boolean(),"Each capability must be true or false.");
    attributeName(p.at("roleAttribute"));
    const auto& roles=p.at("roles");
    check(roles.is_object() && roles.size()<=32 && (inventory || roles.size()>=2),
          "Use at most 32 roles and at least two in a profile.");
    const string letters="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    std::set<string> values;
    for (const auto& [role,val]:roles.items()) {
        const string name=val;
        check(label(role,48) && token(name,letters+"_-.",63) && letters.find(name[0])!=string::npos,
              "Invalid logical role or RADIUS value.");
        check(values.insert(name).second,"Ambiguous role mapping.");
    }
}
inline Json document(const string& raw, bool inventory) {
    try {
        auto doc=parse(raw);
        validate(doc,inventory);
        return doc;
    } catch(const Json::exception&) {
        throw std::runtime_error(inventory?"Invalid target JSON or value type.":"Invalid profile JSON or value type.");
    } catch(const std::runtime_error& e) {
        throw std::runtime_error(string(inventory?"Target: ":"Profile: ")+e.what());
    }
}

// The caller has already validated the data. Only fixed protocol operations
// and a bounded string attribute enter a plan. A plan confers no authority.
inline Json plan(const Json& p) {
    for (auto key:capabilities)
        check(p.at("capabilities").at(key)==true,"Incomplete capabilities for reversible admission.");
    const auto& attr=p.at("roleAttribute");
    string attribute=attributeName(attr);
    Json mappings=Json::object();
    for (const auto& [role,val]:p.at("roles").items())
        mappings[role]={{"attribute",attribute},{"value",val}};
    return {{"schema","censorate.plan.v1"},{"labOnly",true},{"profile",p.at("id")},{"revision",p.at("revision")},
            {"target",p.at("target")},{"driver",p.at("driver")},{"roleAttribute",attr},{"mappings",mappings},
            {"join","Access-Accept"},{"change","CoA-Request"},{"rollback","restore-prior"},
            {"selectors",{"NAS-Identifier","User-Name","Acct-Session-Id","NAS-Port","Calling-Station-Id"}}};
}

using Digest=string (*)(const string&);
inline Json review(const string& raw, const string* targetRaw, Digest sha256) {
    const auto p=document(raw,false);
    const string digest=sha256(raw);
    Json report={{"schema","censorate.compatibility.v1"},{"labOnly",true},{"hardwareVerified",false},
                 {"enforced",false},{"profile",p},{"sha256",digest},{"plan",nullptr},
                 {"target",nullptr},{"targetSha256",nullptr},{"issues",Json::array()}};
    auto issue=[&](const char* code,const string& field,const char* message) {
        report["issues"].push_back({{"code",code},{"field",field},{"message",message}});
    };
    for (auto key:capabilities)
        if (p.at("capabilities").at(key)==false)
            issue("profile_capability",key,"The profile lacks this required capability.");
    if (!targetRaw) {
        report["status"]="unchecked";
        return report;
    }
    const auto t=document(*targetRaw,true);
    report["target"]=t;
    report["targetSha256"]=sha256(*targetRaw);
    const auto& pin=t.at("profile");
    if (p.at("id")!=pin.at("id")) issue("id_mismatch","id","The target pins a different profile.");
    if (p.at("revision")!=pin.at("revision")) issue("revision_mismatch","revision","The reviewed revision differs.");
    if (digest!=pin.at("sha256").get<string>()) issue("digest_mismatch","sha256","Profile bytes differ from the reviewed SHA-256.");
    for (auto key:identity)
        if (p.at("target").at(key)!=t.at("target").at(key))
            issue("target_mismatch",key,"The device and profile must match exactly.");
    for (auto key:capabilities)
        if (t.at("capabilities").at(key)==false)
            issue("target_capability",key,"The target lacks this required capability.");
    if (p.at("roleAttribute")!=t.at("roleAttribute"))
        issue("attribute_mismatch","roleAttribute","RADIUS role attributes differ.");
    const auto& roles=p.at("roles");
    const auto& installed=t.at("roles");
    for (const auto& [role,value]:roles.items()) {
        if (!installed.contains(role)) issue("role_missing",role,"The target lacks this role.");
        else if (installed.at(role)!=value) issue("role_mismatch",role,"The installed RADIUS value differs.");
    }
    const string prior=t.at("priorRole"), requested=t.at("requestedRole");
    if (prior==requested) issue("no_change","requestedRole","The requested role is already assigned.");
    if (!roles.contains(prior)) issue("unknown_prior","priorRole","The previous role has no restoration mapping.");
    if (!roles.contains(requested)) issue("unknown_request","requestedRole","The requested role has no mapping.");
    if (!report.at("issues").empty()) {
        report["status"]="blocked";
        return report;
    }
    report["status"]="compatible";
    auto bound=plan(p);
    bound["sha256"]=digest;
    bound["targetSha256"]=report.at("targetSha256");
    bound["priorRole"]=prior;
    bound["requestedRole"]=requested;
    bound["assignValue"]=roles.at(requested);
    bound["restoreValue"]=roles.at(prior);
    report["plan"]=std::move(bound);
    return report;
}
} // namespace controller

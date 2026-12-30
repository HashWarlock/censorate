#pragma once
// Verify the signature outside this header, using the independently selected
// key. This scope and time check runs unmodified in native and WASI builds.
#include "telemetry.hpp"

namespace nac::endpoint {
inline Json trust(const string& bytes) {
    try {
        auto t=parse(bytes);
        shape(t,{"schema","issuer","site","source","asset","mac","segment"});
        require(t.at("schema")=="censorate.endpoint-trust.v1" && hex64(t.at("issuer")) &&
            label(t.at("site")) && label(t.at("source")) && mac(t.at("mac")) && segment(t.at("segment")));
        string id=t.at("asset");
        require(id.size()==32 && id.find_first_not_of("0123456789abcdef")==string::npos);
        return t;
    } catch(const std::exception&) {throw std::runtime_error("Invalid endpoint source pin or scope.");}
}

inline Json verifiedReport(const Json& doc,const Json& pin,const Json& registry,uint64_t now=0) {
    try {
        shape(doc,{"schema","asset","issuedUs","sequence","challenge","batch","imageSha256","rule","engine","policySha256"});
        require(doc.at("schema")=="censorate.endpoint-report.v1" && doc.at("asset")==pin.at("asset") &&
                hex64(doc.at("challenge")) && hex64(doc.at("imageSha256")) && hex64(doc.at("policySha256")) &&
                label(doc.at("engine")) && label(doc.at("rule")));
        auto issued=timeUs(doc.at("issuedUs"));
        timeUs(doc.at("sequence"));
        const auto& batch=doc.at("batch");
        validateBatch(batch);
        require(batch.at("site")==pin.at("site") && batch.at("site")==registry.at("site") &&
                batch.at("source")==pin.at("source"));
        unsigned matches=0;
        for(const auto& a:registry.at("assets"))if(a.at("mac")==pin.at("mac")) {
            require(a.at("site")==pin.at("site") && a.at("id")==pin.at("asset") && !a.at("retired").get<bool>());
            ++matches;
        }
        require(matches==1 && batch.at("connections").size()==1 && batch.at("detections").size()==1);
        const auto& c=batch.at("connections").front();
        const auto& d=batch.at("detections").front();
        for(auto k:{"mac","segment"})require(c.at(k)==pin.at(k) && d.at(k)==pin.at(k));
        for(auto k:{"instance","process"})require(c.at(k)==d.at(k));
        for(auto row:{&c,&d}){
            auto us=timeUs(row->at("us"));
            require(us<=issued && issued-us<alertUs);
        }
        if(now)require(issued<=now && now-issued<alertUs);
        return batch;
    } catch(const std::exception&) {throw std::runtime_error("Invalid, stale or out-of-scope endpoint report.");}
}
inline void provenance(Json& result,const Json& doc) {
    result["sourceVerified"]=true;
    auto fields=doc;
    fields.erase("batch");
    result["sourceReport"]=std::move(fields);
}
}

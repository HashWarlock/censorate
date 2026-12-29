#pragma once
// Fixed, isolated HTTP fixtures. Only the simulator owns lwIP sockets.
// No packet, journal or profile can select another destination or command.
#include "../controller/recovery.hpp"
#include <array>
#include <string_view>

namespace services {
using recovery::Json;
using recovery::string;
using recovery::require;
using std::to_string;
constexpr int print=9010, finance=9020, fix=9030;
struct Path {
    int station, ip, port;
    const char *mac, *client, *service;
};
constexpr std::array<Path,5> paths{{
    {17,41,print,  "11","PR-01","Print"},
    {17,41,finance,"11","PR-01","Finance"},
    {34,10,print,  "22","Guest","Print"},
    {35,35,finance,"23","Control","Finance"},
    {17,41,fix,    "11","PR-01","Remediation"}
}};
constexpr const char* roles[]={recovery::prior,recovery::restricted,recovery::restricted,recovery::prior};
constexpr const char* receipt="PR-01/LAB-01/fix-01";
constexpr const char* restoreId="segmentation-restore";

inline string message(const string& start,const string& body) {
    return start+"\r\nContent-Type: text/plain\r\nContent-Length: "+to_string(body.size())+
           "\r\nConnection: close\r\n\r\n"+body;
}
inline string request(int port,bool check=false) {
    string line,body;
    if(port==print) {line="POST /jobs";body="lab-page";}
    else if(port==finance) line="GET /invoices/42";
    else if(port==fix) {
        line=check?"GET /remediation/PR-01":"POST /remediation/PR-01";
        if(!check)body="session=LAB-01";
    } else throw std::runtime_error("Unknown fixture.");
    return message(line+" HTTP/1.1\r\nHost: lab.example.test:"+to_string(port),body);
}
inline string response(const string& status,const string& body) {
    return message("HTTP/1.1 "+status,body);
}

// State changes only when a server socket delivers a complete request.
// This side knows nothing about the switch role or the expected access matrix.
struct Applications {
    unsigned jobs=0;
    string completed;
    string serve(int port,const string& bytes) {
        if(port==print && bytes==request(print))
            return response("201 Created","job-"+to_string(++jobs)+" queued");
        if(port==finance && bytes==request(finance))
            return response("200 OK","invoice-42 open");
        if(port==fix && bytes==request(fix) && completed.empty()){
            completed=receipt;
            return response("201 Created","completed "+completed);
        }
        if(port==fix && bytes==request(fix,true) && !completed.empty())
            return response("200 OK","verified "+completed);
        return response("400 Bad Request","rejected");
    }
};

// Independent checks of the application outcome, the TCP flow and the
// switch's exact SYN counter. A silent server never supplies a denial.
inline string expected(unsigned stage, int port) {
    if(port==print)return response("201 Created",stage==0?"job-1 queued":"job-2 queued");
    if(port==finance)return response("200 OK","invoice-42 open");
    return stage==1?response("201 Created",string("completed ")+receipt)
                   :response("200 OK",string("verified ")+receipt);
}
inline void checkPayload(const Json& packet,const string& wire) {
    constexpr char digits[]="0123456789abcdef";
    string suffix;
    for(unsigned char b:wire){suffix+=digits[b>>4];suffix+=digits[b&15];}
    const auto& layers=packet.at("layers");
    require(packet.at("evidence")==wire.substr(0,wire.find("\r\n")) &&
            !layers.empty() && layers.back().at("name")=="HTTP" && layers.back().at("n")==wire.size() &&
            packet.at("hex").get_ref<const string&>().ends_with(suffix),"Application bytes do not match.");
}
struct Exercise {
    unsigned phase=0, lastFrame=0, counters[5]{};
    bool completed=false, verified=false;
    Json binding;
    std::set<unsigned> flows;

    Json requests() const {
        require(phase<4,"Unexpected application phase.");
        Json jobs=Json::array();
        for(auto p:paths)
            jobs.push_back({{"station",p.station},{"port",p.port},{"request",request(p.port,phase==2)}});
        return jobs;
    }

    Json check(const Json& input) {
        require(phase<4 && input.at("role")==roles[phase],"Unexpected switch role.");
        const auto& identity=input.at("binding");
        recovery::identity(identity);
        require(identity.at("device")=="PR-01" && identity.at("session")=="LAB-01" &&
                identity.at("mac")=="02:00:00:00:00:11" && identity.at("port")==8 &&
                (!phase || binding==identity),"Session changed.");
        if(!phase)binding=identity;
        auto& trials=input.at("trials");
        require(trials.is_array() && trials.size()==paths.size(),"Missing application trial.");
        Json proofs=Json::array(), rows=Json::array();
        for(unsigned i=0;i<paths.size();++i) {
            auto p=paths[i];
            const auto& trial=trials.at(i);
            const auto& syn=trial.at("syn");
            unsigned id=syn.at("id"),flow=syn.at("flow");
            require(id && flow && flows.insert(flow).second && syn.at("op")=="TCP_SYN" &&
                    syn.at("src").get<string>().starts_with("192.0.2."+to_string(p.ip)+":") &&
                    syn.at("observation").at("mac")==string("02:00:00:00:00:")+p.mac &&
                    syn.at("dst")=="192.0.2.20:"+to_string(p.port),"Unrelated or repeated SYN.");
            Json proof=trial.at("counter");
            proof["frame"]=id;proof["reply"]=0u;
            Json row={{"client",p.client},{"service",p.service},{"port",p.port},{"syn",id},
                      {"flow",flow},{"counter",trial.at("counter")}};
            const auto& http=trial.at("http");
            require(http.is_array());
            if(proof.at("action")=="drop"){
                require(http.empty() && trial.at("received")=="" && trial.at("segments")==1,
                        "A denial requires a single dropped SYN and no application traffic.");
                row["result"]="drop";
            }else{
                require(http.size()==2 && trial.at("segments")>=5,"Missing HTTP exchange.");
                const auto& q=http.at(0);const auto& r=http.at(1);
                const string sent=request(p.port,phase==2), reply=expected(phase,p.port);
                require(q.at("id")>id && r.at("id")>q.at("id") && r.at("related")==q.at("id") &&
                        q.at("flow")==flow && r.at("flow")==flow &&
                        q.at("id").is_number_unsigned() && r.at("id").is_number_unsigned() &&
                        q.at("src")==syn.at("src") && q.at("dst")==syn.at("dst") &&
                        r.at("src")==syn.at("dst") && r.at("dst")==syn.at("src") &&
                        q.at("op")==(sent.starts_with("GET")?"HTTP_GET":"HTTP_POST") &&
                        r.at("op")=="HTTP_2XX" && trial.at("received")==reply,"Unverified HTTP exchange.");
                checkPayload(q,sent);
                checkPayload(r,reply);
                proof["reply"]=r.at("id");
                row["request"]=q.at("id");row["reply"]=r.at("id");
                row["operation"]=q.at("evidence");
                row["status"]=r.at("evidence");
                row["result"]=reply.substr(reply.find("\r\n\r\n")+4);
            }
            proofs.push_back(proof);rows.push_back(row);
        }
        require(recovery::serviceProof(proofs,roles[phase],lastFrame,counters),"Unverified service matrix.");
        if(phase==1)completed=true;
        if(phase==2){
            const auto& a=input.at("approval");
            require(completed && a.at("actor")=="Lab operator" && a.at("id")==restoreId &&
                    a.at("binding")==binding && a.at("receipt")==receipt,"Missing matching restore approval.");
            verified=true;
        }
        require(phase!=3 || verified,"Restoration was not verified.");
        ++phase;
        return {{"probes",proofs},{"rows",rows}};
    }
};
} // namespace services

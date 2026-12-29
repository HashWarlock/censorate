#pragma once
// Fixed, isolated HTTP fixtures. Only the simulator owns lwIP sockets.
// No packet, journal or profile can select another destination or command.
#include "recovery.hpp"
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
constexpr uint64_t deadlineUs=1500000;
inline string unavailable() {return response("503 Service Unavailable","repair offline");}
struct Applications {
    string scenario;
    unsigned jobs=0;
    string completed;
    string serve(int port,const string& bytes) {
        if(port==print && bytes==request(print))
            return response("201 Created","job-"+to_string(++jobs)+" queued");
        if(port==finance && bytes==request(finance))
            return response("200 OK","invoice-42 open");
        if(port==fix && bytes==request(fix) && completed.empty()){
            if(scenario=="outage")return unavailable();
            if(scenario=="missing")return "";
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
inline void origin(const Json& syn,const Path& p) {
    require(syn.at("id")!=0 && syn.at("flow")!=0 && syn.at("op")=="TCP_SYN" &&
            syn.at("src").get<string>().starts_with("192.0.2."+to_string(p.ip)+":") &&
            syn.at("observation").at("mac")==string("02:00:00:00:00:")+p.mac &&
            syn.at("dst")=="192.0.2.20:"+to_string(p.port),"Unrelated SYN.");
}
// Packet and HTTP verification is shared with the supervised adapter.
// Each caller independently enforces its state, role and approval checks.
inline std::pair<Json,Json> observeTrials(const Json& input,unsigned phase,const string& scenario,
                                          std::set<unsigned>& flows) {
    require(phase<4);
    auto& trials=input.at("trials");
    require(trials.is_array() && trials.size()==paths.size(),"Missing application trial.");
    Json proofs=Json::array(), rows=Json::array();
    for(unsigned i=0;i<paths.size();++i) {
        auto p=paths[i];
        const auto& trial=trials.at(i);
        const auto& syn=trial.at("syn");
        unsigned id=syn.at("id"),flow=syn.at("flow");
        origin(syn,p);
        require(flows.insert(flow).second,"Repeated flow.");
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
            const bool repair=phase==1 && p.port==fix;
            const bool silent=repair && scenario=="missing";
            const bool down=repair && scenario=="outage";
            require(http.size()==(silent?1:2) && trial.at("segments")>=5,"Missing HTTP exchange.");
            const auto& q=http.at(0);
            const string sent=request(p.port,phase>=2);
            require(q.at("id")>id && q.at("flow")==flow && q.at("id").is_number_unsigned() &&
                    q.at("src")==syn.at("src") && q.at("dst")==syn.at("dst") &&
                    q.at("op")==(sent.starts_with("GET")?"HTTP_GET":"HTTP_POST"),"Unverified request.");
            checkPayload(q,sent);
            row["request"]=q.at("id");
            row["operation"]=q.at("evidence");
            if(silent){
                require(trial.at("received")=="" && trial.at("endUs")>=q.at("us").get<uint64_t>()+deadlineUs,
                        "Reply window incomplete.");
                row["result"]="missing";
                row["waitUs"]=trial.at("endUs").get<uint64_t>()-q.at("us").get<uint64_t>();
            }else{
                const auto& r=http.at(1);
                const auto reply=down?unavailable():expected(phase,p.port);
                require(r.at("id")>q.at("id") && r.at("related")==q.at("id") &&
                        r.at("flow")==flow && r.at("id").is_number_unsigned() &&
                        r.at("src")==syn.at("dst") && r.at("dst")==syn.at("src") &&
                        r.at("op")==(down?"HTTP_5XX":"HTTP_2XX") && trial.at("received")==reply,
                        "Unverified HTTP exchange.");
                checkPayload(r,reply);
                proof["reply"]=r.at("id");
                row["reply"]=r.at("id");
                row["status"]=r.at("evidence");
                row["result"]=reply.substr(reply.find("\r\n\r\n")+4);
                if(repair) {
                    const auto us=q.at("us").get<uint64_t>(),end=r.at("us").get<uint64_t>();
                    require(end>=us && (end-us>deadlineUs)==(scenario=="late"),"Unexpected reply time.");
                    row["elapsedUs"]=end-us;
                    if(scenario=="late")row["result"]="late";
                }
            }
        }
        proofs.push_back(proof);rows.push_back(row);
    }
    return {std::move(proofs),std::move(rows)};
}
struct Exercise {
    string scenario;
    explicit Exercise(string name="restored"):scenario(std::move(name)) {
        require(scenario=="restored" || scenario=="outage" || scenario=="missing" ||
                scenario=="late" || scenario=="rejected" || scenario=="interrupted");
    }
    string role() const {return phase==3 && scenario=="rejected"?recovery::restricted:roles[phase];}
    bool failure() const {return scenario=="outage" || scenario=="missing" || scenario=="late";}
    unsigned phase=0, lastFrame=0, counters[5]{};
    bool completed=false, verified=false;
    Json binding;
    std::set<unsigned> flows;

    Json requests() const {
        require(phase<4,"Unexpected application phase.");
        Json jobs=Json::array();
        for(auto p:paths)
            jobs.push_back({{"station",p.station},{"port",p.port},{"request",request(p.port,phase>=2)}});
        return jobs;
    }

    Json check(const Json& input) {
        require(phase<4 && input.at("role")==role() && (phase<2 || completed),"Unexpected switch role.");
        const auto& identity=input.at("binding");
        recovery::identity(identity);
        require(identity.at("device")=="PR-01" && identity.at("session")=="LAB-01" &&
                identity.at("mac")=="02:00:00:00:00:11" && identity.at("port")==8 &&
                (!phase || binding==identity),"Session changed.");
        if(!phase)binding=identity;
        auto [proofs,rows]=observeTrials(input,phase,scenario,flows);
        // Preserve the observed row even if its bytes cannot authorize a restore.
        // Only a complete, timely five-path matrix is evidence for the worker.
        if(phase==1 && failure() && scenario=="missing"){
            for(unsigned i=0;i<paths.size();++i)
                require(recovery::probe(proofs.at(i),i,i>=3,i==3,lastFrame,counters),"Invalid timeout evidence.");
        }else require(recovery::serviceProof(proofs,role(),lastFrame,counters),"Unverified service matrix.");
        if(phase==1) {
            completed=!failure();
            if(!completed)proofs.erase(4);
        }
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

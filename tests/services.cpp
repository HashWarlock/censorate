// Native fixture and evidence tests. No Python, sockets or controller needed.
#include "../controller/services.hpp"
#include <fstream>
#include <iostream>
using namespace services;

namespace {
unsigned checks=0;
void check(bool ok) {
    require(ok,"Unexpected service test result.");
    ++checks;
}
template<class F> void rejected(F f) {
    try { f(); } catch(const std::exception&){ ++checks;return; }
    throw std::runtime_error("Accepted an incomplete or unrelated exchange.");
}
Json packet(unsigned id, unsigned flow, string op, string src, string dst, const string& data) {
    constexpr char hex[]="0123456789abcdef";
    string bytes;
    for(unsigned char c:data) {bytes+=hex[c>>4];bytes+=hex[c&15];}
    return {{"id",id},{"flow",flow},{"op",op},{"src",src},{"dst",dst},{"hex",bytes},
            {"us",uint64_t(id)*500},{"evidence",data.substr(0,data.find("\r\n"))},
            {"layers",Json::array({{{"name","HTTP"},{"n",data.size()}}})}};
}
Json stage(unsigned phase,const Json& binding) {
    auto trials=Json::array();
    for(unsigned i=0;i<5;++i){
        const auto p=paths[i];
        unsigned flow=5*phase+i+1, id=4*flow;
        bool allowed=i==3 || (i==0 && (phase==0 || phase==3)) || (i==4 && (phase==1 || phase==2));
        string src="192.0.2."+to_string(p.ip)+":51000",dst="192.0.2.20:"+to_string(p.port);
        auto syn=packet(id,flow,"TCP_SYN",src,dst,"");
        syn["observation"]={{"mac",string("02:00:00:00:00:")+p.mac}};
        Json trial={{"counter",{{"cookie",101+i},{"before",phase},{"after",phase+1},
                                  {"action",allowed?"output:20":"drop"}}},
                    {"syn",syn},{"http",Json::array()},{"segments",1u},{"received",""}};
        if(allowed){
            string q=request(p.port,phase==2),r=expected(phase,p.port);
            auto query=packet(id+1,flow,q.starts_with("GET")?"HTTP_GET":"HTTP_POST",src,dst,q);
            auto reply=packet(id+2,flow,"HTTP_2XX",dst,src,r);
            reply["related"]=id+1;
            trial["segments"]=7u;
            trial["http"]=Json::array({query,reply});
            trial["received"]=r;
        }
        trials.push_back(trial);
    }
    Json input={{"trials",trials},{"binding",binding},{"role",roles[phase]}};
    if(phase==2)input["approval"]={{"id",restoreId},{"actor","Lab operator"},{"binding",binding},{"receipt",receipt}};
    return input;
}
}

int main() {
    Applications app;
    check(app.serve(fix,request(fix,true)).starts_with("HTTP/1.1 400"));
    check(app.serve(print,request(fix)).starts_with("HTTP/1.1 400") && app.jobs==0);
    check(app.serve(print,request(print))==response("201 Created","job-1 queued"));
    check(app.serve(finance,request(finance))==response("200 OK","invoice-42 open"));
    check(app.serve(fix,request(fix))==response("201 Created","completed PR-01/LAB-01/fix-01"));
    check(app.serve(fix,request(fix)).starts_with("HTTP/1.1 400"));
    check(app.serve(fix,request(fix,true))==response("200 OK","verified PR-01/LAB-01/fix-01"));
    check(app.serve(print,request(print))==response("201 Created","job-2 queued"));
    Json sample;
    std::ifstream("sample/recovery-restored.json") >> sample;
    const Json binding=sample.at("journal").at("approval").at("binding");
    Exercise run;
    for(unsigned phase=0;phase<4;++phase) {
        const auto original=stage(phase,binding);
        auto invalid=[&](auto alter) {
            auto copy=run;
            auto changed=original;
            alter(changed);
            rejected([&]{copy.check(changed);});
        };
        invalid([](auto& e){e["trials"].erase(4);});
        invalid([](auto& e){e["trials"][1]["counter"]["after"]=0u;});
        invalid([](auto& e){e["trials"][1]["counter"]["action"]="output:20";});
        invalid([](auto& e){e["trials"][2]["segments"]=2u;});
        invalid([](auto& e){e["trials"][2]["syn"]["observation"]["mac"]="02:00:00:00:00:11";});
        invalid([](auto& e){e["trials"][3]["http"].erase(1);});
        invalid([](auto& e){e["trials"][3]["http"][1]["related"]=1u;});
        invalid([](auto& e){e["trials"][3]["http"][1]["src"]="192.0.2.20:9010";});
        invalid([](auto& e){e["trials"][3]["http"][1]["flow"]=1u;});
        invalid([](auto& e){e["trials"][3]["received"]="";});
        if(phase)invalid([](auto& e){e["binding"]["start"]=99u;});
        if(phase==1 || phase==2){
            invalid([](auto& e){e["trials"][4]["http"][1]["hex"]="00";});
            invalid([](auto& e){e["trials"][4]["received"]=response("200 OK","verified PR-01/LAB-02/fix-01");});
        }
        if(phase==2){
            invalid([](auto& e){e.erase("approval");});
            invalid([](auto& e){e["approval"]["receipt"]="PR-01/LAB-02/fix-01";});
            invalid([](auto& e){e["approval"]["binding"]["port"]=9u;});
            invalid([](auto& e){e["approval"]["actor"]="";});
            invalid([](auto& e){e["approval"]["id"]="segmentation-quarantine";});
        }
        check(run.check(original).at("rows").size()==5);
        rejected([&]{auto copy=run;copy.check(original);});
    }
    check(run.verified && run.completed);
    for(string scenario:{"missing","late","outage"}){
        Applications fault;
        fault.scenario=scenario;
        Exercise denied(scenario);
        denied.check(stage(0,binding));
        auto app=stage(1,binding);
        auto& test=app["trials"][4];
        auto& http=test["http"];
        const auto time=http[0].at("us").get<uint64_t>();
        auto reply=fault.serve(fix,request(fix));
        if(scenario=="missing"){
            check(reply.empty());
            http.erase(1);
            test["received"]="";
            test["endUs"]=time+deadlineUs-1;
            rejected([&]{auto copy=denied;copy.check(app);});
            test["endUs"]=time+deadlineUs;
        }else if(scenario=="late"){
            check(reply==expected(1,fix));
            http[1]["us"]=time+deadlineUs;
            rejected([&]{auto copy=denied;copy.check(app);});
            http[1]["us"]=time+deadlineUs+1;
        }else{
            check(reply==unavailable());
            rejected([&]{auto copy=denied;copy.check(app);});
            auto& r=http[1];
            auto id=r.at("id");
            r=packet(id.get<unsigned>(),r.at("flow").get<unsigned>(),"HTTP_5XX",r.at("src"),r.at("dst"),reply);
            r["related"]=http[0].at("id");
            test["received"]=reply;
        }
        auto result=denied.check(app);
        check(!denied.completed && !denied.verified && result.at("probes").size()==4);
        rejected([&]{denied.check(stage(2,binding));});
    }
    std::cout<<"PASS  "<<checks<<" native application and evidence checks\n";
}

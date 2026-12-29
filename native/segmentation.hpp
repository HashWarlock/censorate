#pragma once
// Offline verification shared with the private lab producer. No controller
// transport or service client is linked into the host.
#include "registry.hpp"
#include "digest.hpp"
#include "../controller/services.hpp"
#include <stop_token>

namespace app::seg {
using namespace services;

// Bind the hash, application bytes and graph to a single bounded snapshot.
// Never follow filenames from the report or trust a cached decoder transcript.
inline Json decode(const string& raw) {
    auto le=[&](size_t pos) {
        uint32_t v=0;
        for(int i=3;i>=0;--i)v=(v<<8)|uint8_t(raw.at(pos+i));
        return v;
    };
    require(raw.size()<=nac::max_file && le(0)==0xa1b2c3d4 && le(4)==0x40002 &&
            le(8)==0 && le(12)==0 && le(16)==65535 && le(20)==1,"Expected lab Ethernet PCAP.");
    vector<string> hex;
    uint64_t previous=0;
    for(size_t off=24;off<raw.size();) {
        auto n=le(off+8);
        auto us=uint64_t(le(off))*1000000+le(off+4);
        require(le(off+4)<1000000 && us>=previous && n==le(off+12) && n>=14 && n<=1600 &&
                off+16+n<=raw.size() && hex.size()<1024,"Truncated or unordered capture.");
        previous=us;
        string bytes;
        for(uint8_t b:string_view(raw).substr(off+16,n)) {
            bytes+="0123456789abcdef"[b>>4];
            bytes+="0123456789abcdef"[b&15];
        }
        hex.push_back(std::move(bytes));
        off+=n+16;
    }
    require(!hex.empty());
    Pipe input;
    Child decoder("analyze",{"-"},input.ends[0]);
    close(input.ends[0]);input.ends[0]=-1;
#ifndef _WIN32
    std::signal(SIGPIPE,SIG_IGN);
#endif
    bool sent=false;
    std::jthread feeder([&] {
        size_t pos=0;
        while(pos<raw.size()){
            auto n=::write(input.ends[1],raw.data()+pos,raw.size()-pos);
            if(n<=0)break;
            pos+=n;
        }
        close(input.ends[1]);input.ends[1]=-1;
        sent=pos==raw.size();
    });
    char line[65536];
    vector<string> lines;
    while(fgets(line,sizeof line,decoder.stream()))lines.emplace_back(line);
    feeder.join();
    require(sent && !ferror(decoder.stream()) && decoder.wait()==0 && lines.size()==hex.size(),"FTLC decode failed.");
    auto packets=Json::array();
    for(size_t i=0;i<hex.size();++i){
        auto frame=Json::parse(lines[i]);
        require(frame.at("id")==i+1 && frame.at("size")==hex[i].size()/2);
        frame["hex"]=std::move(hex[i]);
        packets.push_back(std::move(frame));
    }
    return packets;
}

inline const Json& at(const Json& packets,const Json& id) {
    recovery::number(id,packets.size());
    require(id!=0);
    return packets.at(id.get<unsigned>()-1);
}
inline Json flow(const Json& packets,const Json& syn) {
    Json out=Json::array();
    for(const auto& p:packets)if(p.at("flow")==syn.at("flow"))out.push_back(p);
    require(out.at(0).at("id")==syn.at("id"));
    if(out.size()>1) {
        require(out.at(1).at("op")=="TCP_SYNACK" && out.at(1).at("related")==syn.at("id") &&
                out.at(2).at("op")=="TCP_OPEN" && out.at(2).at("related")==out.at(1).at("id"),
                "Incomplete handshake.");
    }
    return out;
}
inline string packetId(const Json& id) {return "packet:"+id.dump();}

inline void resolveTrials(const Json& packets,Json& input) {
    auto& trials=input.at("trials");
    require(trials.is_array() && trials.size()==paths.size());
    for(auto& t:trials) {
        const auto& syn=at(packets,t.at("syn"));
        auto stream=flow(packets,syn);
        t["syn"]=syn;
        require(stream.size()<=16,"Unexpected service stream length.");
        t["segments"]=stream.size();
        t["http"]=Json::array();
        unsigned id=syn.at("id");
        for(const auto& p:stream) {
            const string op=p.at("op");
            require(p.at("id")==id++,"Interleaved service trial.");
            if(op.starts_with("HTTP_"))t["http"].push_back(p);
            else require(op.starts_with("TCP_") && p.at("layers").back().at("name")=="TCP","Unexpected data.");
        }
        t["last"]=stream.back().at("id");
        // The first FIN ends the opportunity to receive the missing reply.
        // Slow FIN/ACK processing after that must not extend the deadline.
        if(stream.size()>1) {
            auto fin=std::ranges::find_if(stream,[](const auto& p){return p.at("op")=="TCP_FIN";});
            require(fin!=stream.end() && !t.at("http").empty() &&
                    fin->at("id")>t.at("http").back().at("id"),"Incomplete service close.");
            t["endUs"]=fin->at("us");
        }
    }
}

inline Json checkpoint(Exercise& exercise,const Json& packets,Json input) {
    resolveTrials(packets,input);
    const auto& trials=input.at("trials");
    auto checked=exercise.check(input);
    auto& rows=checked.at("rows");
    for(unsigned i=0;i<rows.size();++i){
        auto& row=rows.at(i);
        row["last"]=trials.at(i).at("last");
        require(i==0 || rows.at(i-1).at("last")<row.at("syn"));
        row["flowId"]="flow:"+row.at("flow").dump();
        row["packets"]=Json::array();
        for(auto key:{"syn","request","reply"})if(row.contains(key))row["packets"].push_back(packetId(row.at(key)));
    }
    exercise.lastFrame=rows.back().at("last");
    return checked;
}

inline Json change(Exercise& run,const Json& packets,const Json& data,bool restore) {
    auto index=restore?4u:0u;
    auto& old=paths[index];
    const auto& syn=at(packets,data.at("syn"));
    const auto& requestFrame=at(packets,data.at("request"));
    origin(syn,old);
    auto stream=flow(packets,syn);
    require(run.flows.insert(syn.at("flow").get<unsigned>()).second && stream.size()>=4 &&
            stream.at(3).at("id")==requestFrame.at("id") && requestFrame.at("src")==syn.at("src") &&
            requestFrame.at("dst")==syn.at("dst"),"Unrelated session.");
    require(stream.size()==5 && stream.at(2).at("id")==syn.at("id").get<unsigned>()+2 &&
            stream.back().at("id")==requestFrame.at("id").get<unsigned>()+1 &&
            stream.back().at("op")=="TCP_RESET" && stream.back().at("src")==syn.at("src"),
            "Expected local stream teardown.");
    checkPayload(requestFrame,request(old.port,restore));
    auto hit=[&](const char* key,const Json& frame,bool allow) {
        Json proof=data.at(key);
        proof["frame"]=frame.at("id");proof["reply"]=0u;
        require(recovery::probe(proof,index,allow,false,run.lastFrame,run.counters),"Bad transition counter.");
    };
    hit("connect",syn,true);
    require(requestFrame.at("op")== (restore?"HTTP_GET":"HTTP_POST"),"Unexpected old stream request.");
    const auto& masks=data.at("masks");
    const auto& before=data.at("before");
    const auto& after=data.at("after");
    require(before.is_array() && before.size()==5 && after.is_array() && after.size()==5);
    require(masks.is_array() && masks.size()>=9 && masks.size()<=75);
    for(auto key:{"start","closeAck","closed","openAck"})recovery::number(data.at(key),masks.size());
    unsigned start=data.at("start"),closed=data.at("closed");
    unsigned closeAck=data.at("closeAck"),openAck=data.at("openAck");
    require(start>=3 && start<=closeAck && closeAck+3<=closed && closed<=openAck && openAck+3<=masks.size());
    for(unsigned i=0;i<5;++i){
        recovery::number(before.at(i));recovery::number(after.at(i));
        require(before.at(i)>=run.counters[i] && after.at(i)==before.at(i).get<unsigned>()+masks.size(),
                "Unconfirmed probe total.");
        run.counters[i]=after.at(i);
    }
    auto first=at(packets,data.at("first")).at("id").get<unsigned>();
    require(first==stream.at(2).at("id").get<unsigned>()+1 && requestFrame.at("id")==first+5*masks.size());
    const unsigned prior=restore?24:9,next=restore?9:24;
    unsigned cut=0,opened=0;
    for(unsigned r=0;r<masks.size();++r) {
        const auto& mask=masks.at(r);
        recovery::number(mask,31);
        if(mask==prior)require(!cut && r<=closeAck,"Previous access persisted.");
        else if(mask==8) {require(!opened && r>=start && r<=openAck);if(!cut)cut=r;}
        else {require(mask==next && cut && r>=closed,"Transient access or lost control.");if(!opened)opened=r;}
        for(unsigned i=0;i<5;++i){
            const auto& p=packets.at(first-1+5*r+i);
            origin(p,paths[i]);
            require(p.at("src")=="192.0.2."+to_string(paths[i].ip)+":"+to_string(16384+(restore?100:0)+r) &&
                    run.flows.insert(p.at("flow").get<unsigned>()).second && p.at("size")==54,"Reused probe.");
        }
    }
    require(cut && opened && opened>=cut+2,"Missing closed interval.");
    run.lastFrame=first-1+5*masks.size();
    hit("counter",requestFrame,false);
    run.lastFrame=stream.back().at("id");
    auto result=data;
    result.update({{"reset",run.lastFrame},{"service",old.service},{"flowId","flow:"+syn.at("flow").dump()},
                   {"packets",Json::array({packetId(syn.at("id")),packetId(requestFrame.at("id")),packetId(stream.back().at("id"))})},
                   {"closedRounds",opened-cut},{"probes",5*masks.size()},{"result","existing_stream_blocked"},
                   {"last",run.lastFrame},{"operation",restore?"restore":"quarantine"}});
    return result;
}

// Reconstruct a report from fixed fields. The saved rows are never a source
// of policy decisions. Frame IDs and counters are checked against the journal,
// decoded conversations and prior observations before accepting each phase.
inline Json assemble(const Json& input,const Json& review,const Json& packets,const string& hash) {
    string scenario=input.at("scenario");
    Exercise run(scenario);
    bool stopped=scenario=="interrupted", rejected=scenario=="rejected";
    unsigned stages=stopped?1:run.failure()?2:4;
    const auto& approval=review.at("approval");
    const auto& binding=approval.at("binding");
    require(approval.at("id")=="segmentation-quarantine" &&
            binding.at("sha256")=="2f997ea854bbca8bb380acf6c0c19f37a5fb2c53b26be92851213a41bf0cb845" &&
            binding.at("targetSha256")=="f4556be3a16668f51b68524bf7df023a7614305b9330b04d40cd954e2d5a9a58");
    const auto& events=review.at("events");
    require(events.size()==(stopped?3:2*stages) && review.at("state")==
            (stopped?"unresolved":rejected?"retry_required":run.failure()?"held":"restored"));
    Json join={{"guest","Access-Reject"},{"result","Access-Accept"},{"attribute","Filter-Id"},{"value","printer-filter"}};
    Json restore=stages==4?Json{{"id",restoreId},{"actor","Lab operator"},{"receipt",receipt},{"binding",binding}}:Json(nullptr);
    Json sent=Json::array(),phases=Json::array(),changes=Json::array();
    for(unsigned i=0;i<events.size();++i) {
        const auto& e=events.at(i);
        const char* kinds[]={"intent","response","readback","verify"};
        require(e.at("kind")==kinds[i%4]);
        if(i%4==1){
            string result=i==5 && rejected?"CoA-NAK":"CoA-ACK";
            require(e.at("result")==result);
            sent.push_back({{"result",result},{"attribute","Filter-Id"},
                {"value",i==1?"remediate-only":"printer-filter"},{"operation",i==1?"quarantine":"restore"}});
        } else {
            const auto& proof=e.at("evidence");
            require(proof.at("binding")==binding &&
                    proof.at("role")==((!i || (i>=6 && !rejected))?recovery::prior:recovery::restricted));
            if(i==4)require(e.at("id")==restoreId);
        }
    }
    require(join==input.at("join") && restore==input.at("approval") && sent==input.at("dispatches"));
    const auto& recorded=input.at("phases");
    const auto& transitions=input.at("transitions");
    require(recorded.is_array() && recorded.size()==stages && transitions.is_array() &&
            transitions.size()==(scenario=="restored"?2:1));
    unsigned checkpoints[]={0,3,4,7};
    const char* steps[]={"quarantine","verify","restore","verify"};
    std::set<unsigned> counted;
    for(unsigned i=0;i<stages;++i) {
        auto& event=events.at(checkpoints[i]);
        auto& proof=event.at("evidence");
        auto& recordedRows=recorded.at(i).at("rows");
        require(recordedRows.is_array() && recordedRows.size()==5 && recordedRows.at(0).at("syn")>run.lastFrame);
        Json trials=Json::array();
        for(unsigned j=0;j<5;++j) {
            const auto& row=recordedRows.at(j);
            string reply;
            if(row.contains("reply"))reply=i==1 && j==4 && scenario=="outage"?unavailable():expected(i,paths[j].port);
            trials.push_back({{"syn",row.at("syn")},{"counter",row.at("counter")},{"received",reply}});
        }
        auto checked=checkpoint(run,packets,{{"binding",binding},{"role",proof.at("role")},
                                           {"approval",restore},{"trials",trials}});
        require(checked.at("probes")==proof.at("probes"),"Journal disagrees with service results.");
        phases.push_back({{"role",proof.at("role")},{"rows",checked.at("rows")},{"step",steps[i]},
                          {"event",checkpoints[i]+1},{"operation",i<2?"quarantine":"restore"}});
        if(!i || (i==2 && !rejected)) {
            auto t=transitions.at(i/2);
            recovery::shape(t,{"syn","connect","first","before","after","masks","start","closeAck","closed","openAck","request","counter"});
            changes.push_back(change(run,packets,t,i==2));
        }
    }
    require(run.lastFrame==packets.size(),"Unaccounted capture suffix.");
    // Recount every client ingress in the PCAP. Even denied frames and
    // teardown packets increment the corresponding exact-match rule.
    std::map<unsigned,Json> readings;
    for(const auto& phase:phases)
        for(const auto& row:phase.at("rows"))readings.emplace(row.at("syn").get<unsigned>(),row.at("counter"));
    for(const auto& t:changes) {
        readings.emplace(t.at("syn").get<unsigned>(),t.at("connect"));
        readings.emplace(t.at("request").get<unsigned>(),t.at("counter"));
    }
    std::array<unsigned,5> counts{};
    unsigned seen=0,transit=0;
    for(const auto& p:packets) {
        const string op=p.at("op");
        if(op=="ARP_WHO" || op=="ARP_REPLY" || op=="ARP_ANNOUNCE"){
            require(p.at("size")==42 && p.at("layers").back().at("name")=="ARP");
            continue;
        }
        const unsigned id=p.at("id");
        require(run.flows.contains(p.at("flow").get<unsigned>()),"Unaccounted flow.");
        bool client=false;
        for(unsigned i=0;i<paths.size();++i) {
            auto& path=paths[i];
            if(!p.at("src").get_ref<const string&>().starts_with("192.0.2."+to_string(path.ip)+":") ||
               p.at("dst")!="192.0.2.20:"+to_string(path.port))continue;
            client=true;
            if(transit<changes.size() && id==changes.at(transit).at("first")){
                require(changes.at(transit).at("before")==Json(counts),"Inconsistent pre-change counters.");
                ++transit;
            }
            require(p.at("observation").at("mac")==string("02:00:00:00:00:")+path.mac);
            if(readings.contains(id)){
                const auto& reading=readings.at(id);
                require(reading.at("cookie")==101+i && reading.at("before")==counts[i],"Counter and capture disagree.");
                ++seen;
            }
            ++counts[i];break;
        }
        if(!client)require(p.at("observation").at("mac")=="02:00:00:00:00:14" &&
                           p.at("src").get_ref<const string&>().starts_with("192.0.2.20:"),"Unexpected sender.");
        if(op=="TCP_SYN")require(counted.insert(p.at("flow").get<unsigned>()).second,"Repeated SYN.");
    }
    require(seen==readings.size() && transit==changes.size() && counted==run.flows,"Incomplete counter coverage.");
    string reason=stopped?"interrupted":scenario=="missing"?"missing_reply":scenario=="outage"?"service_unavailable":
                  scenario=="late"?"late_reply":review.at("reason").get<string>();
    return {{"schema","censorate.segmentation.v2"},{"labOnly",true},{"siteEnforcement",false},{"hardwareVerified",false},
            {"scenario",scenario},{"frames",packets.size()},{"captureSha256",hash},{"deadlineUs",deadlineUs},
            {"binding",binding},{"journal",review.at("sha256")},{"join",join},{"dispatches",sent},{"approval",restore},
            {"phases",phases},{"transitions",changes},{"state",stopped?Json("inconclusive"):review.at("state")},
            {"reason",reason},{"action",review.at("action")},{"observed",review.at("observed")},{"attention",review.at("attention")}};
}

inline Segmentation load(const string& path) {
    auto raw=ConfigFile(path+"/services.pcap").bytes();
    auto report=recovery::parse(ConfigFile(path+"/result.json").bytes());
    auto review=recovery::review(ConfigFile(path+"/transaction.json").bytes(),digest);
    auto hash=digest(raw);
    require(report.at("captureSha256")==hash && report.at("journal")==review.at("sha256"),"Mismatched lab files.");
    auto seal=report.at("sha256");
    report.erase("sha256");
    require(seal==digest(report.dump()),"Damaged service report.");
    auto packets=decode(raw);
    auto input=report;
    for(auto& t:input.at("transitions"))
        for(auto key:{"reset","service","flowId","packets","closedRounds","probes","result","last","operation"})t.erase(key);
    auto rebuilt=assemble(input,review,packets,hash);
    require(rebuilt.dump()==report.dump(),"Reported claims disagree with observed evidence.");
    rebuilt["sha256"]=seal;
    return {std::move(rebuilt),std::move(review),std::move(packets)};
}
} // namespace app::seg

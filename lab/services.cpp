// Disposable Linux lab only. The supervisor supplies the fixed switch ports
// and owns RADIUS. Only a new, journalled controller intent can cause a change.
#include "transition.hpp"
#include "../native/signer.hpp"
#include <fcntl.h>

namespace fixture {
using namespace app;
const std::array<string,6> cases={"restored","outage","missing","late","rejected","interrupted"};

void save(const string& path,const string& bytes) {
    auto tmp=path+".part";
    int fd=open(tmp.c_str(),O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC,0600);
    require(fd>=0 && ::write(fd,bytes.data(),bytes.size())==ssize_t(bytes.size()) &&
            !fsync(fd) && !close(fd) && !rename(tmp.c_str(),path.c_str()),"Cannot save lab evidence.");
}

struct Lab {
    string root;
    std::unique_ptr<ManagedPort> managed;
    std::unique_ptr<Signer> repairSigner;
    Network net;
    std::map<int,int> ports;
    Exercise run;
    Applications apps;
    Json phases=Json::array(),changes=Json::array();
    Lab(const string& dir,const string& tmp,const string& scenario,const string& guest):
        root(dir),managed(guest.empty()?nullptr:std::make_unique<ManagedPort>(guest)),net(tmp,managed.get()),run(scenario) {
        apps.scenario=scenario;
        // This key is outside the guest image. Only the service fixture
        // attests that it issued a receipt, never that the repair worked.
        if(managed) {
            const auto path=guest+"/repair.pem";
            repairSigner=std::make_unique<Signer>(path);
            require(!unlink(path.c_str()));
        }
        auto fds=next();
        for(int n:{17,20,34,35})ports[n]=fds.at(to_string(n)).get<int>();
        net.drain();
        send({{"started",true}});
    }
    Json sample(bool lookup,const string& challenge={}) {
        net.sockets=Json::array();
        auto trials=Json::array();
        for(auto& p:paths){
            if(managed && p.station==17)trials.push_back(net.managedTransfer(p,lookup,apps,challenge));
            else trials.push_back(net.transfer(p,request(p.port,lookup),apps));
            net.drain();
        }
        save(root+"/services.pcap",net.pcap);
        save(root+"/sockets.json",net.sockets.dump()+"\n");
        return trials;
    }
    string completion(const Json& input,const Json& trials) {
        require(managed && repairSigner && input.at("lookup")==false && apps.completed==receipt &&
                trials.at(4).at("received")==expected(1,fix));
        const auto& job=input.at("repair");
        nac::shape(job,{"transaction","quarantine","start"});
        require(nac::hex64(job.at("transaction")) && job.at("quarantine")==input.at("challenge"));
        Json report={{"schema","censorate.repair-claim.v1"},{"service","Lab repair"},{"site","Lab"},
            {"asset","aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},{"mac","02:00:00:00:00:11"},
            {"transaction",job.at("transaction")},{"quarantine",job.at("quarantine")},
            {"session","LAB-01"},{"start",job.at("start")},{"receipt",apps.completed},
            {"completedUs",stamp()},{"status","completed"}};
        auto bytes=repairSigner->sign(report.dump());
        repairSigner.reset();
        return bytes;
    }
    void check(Json input) {
        input["trials"]=sample(run.phase>=2);
        auto check=seg::checkpoint(run,seg::decode(net.pcap),input);
        phases.push_back({{"rows",check.at("rows")}});
        send({{"probes",check.at("probes")},{"frames",net.frames}});
    }
    void move(bool restore) {
        require((!restore && run.phase==1) || (restore && run.phase==3 && run.verified));
        auto data=transition(net,ports,restore);
        save(root+"/services.pcap",net.pcap);
        auto row=seg::change(run,seg::decode(net.pcap),data,restore);
        changes.push_back(std::move(data));
        send({{"transition",row.at("probes")}});
    }
    void report(Json input,bool partial) {
        input["scenario"]=partial?"interrupted":run.scenario;
        input["phases"]=phases;
        input["transitions"]=changes;
        auto review=recovery::review(ConfigFile(root+"/transaction.json").bytes(),digest);
        auto packets=seg::decode(net.pcap);
        auto report=seg::assemble(input,review,packets,digest(net.pcap));
        report["sha256"]=digest(report.dump());
        string events;
        for(auto& p:packets) {p.erase("hex");events+=p.dump()+"\n";}
        // Keep the last complete baseline and transition independently of
        // later capture/journal updates while the verification is running.
        string output=partial && run.scenario!="interrupted"?root+"/checkpoint":root;
        if(output!=root){
            require(std::filesystem::create_directory(output));
            save(output+"/transaction.json",ConfigFile(root+"/transaction.json").bytes());
            save(output+"/services.pcap",net.pcap);
        }
        save(output+"/events.jsonl",events);
        save(output+"/result.json",report.dump(2)+"\n");
        int dir=open(output.c_str(),O_DIRECTORY|O_RDONLY);
        require(dir>=0 && !fsync(dir) && !close(dir));
        send({{"state",report.at("state")},{"reason",report.at("reason")}});
    }
    void serve() {
        for(;;){
            auto input=next();
            const auto& kind=input.at("kind");
            if(kind=="sample"){
                Json response={{"trials",sample(input.at("lookup"),input.value("challenge",""))}};
                if(input.contains("repair"))response["completion"]=completion(input,response.at("trials"));
                if(managed){response["report"]=managed->report;response["guest"]=managed->boot;}
                send(response);
            }
            else if(kind=="stop")return;
            else if(kind=="check")check(input);
            else if(kind=="transition")move(input.at("restore"));
            else if(kind=="checkpoint")report(input,true);
            else if(kind=="interrupted"){
                require(run.scenario=="interrupted");
                auto saved=seg::load(root);
                send({{"state",saved.report.at("state")},{"reason",saved.report.at("reason")}});
                return;
            }else {require(kind=="finish");report(input,false);return;}
        }
    }
};
void replay(const string& root) {
    Json sessions=Json::array();
    for(const auto& name:cases) {
        auto evidence=seg::load(root+"/"+name);
        sessions.push_back({{"report",evidence.report},{"rows",evidence.packets}});
    }
    auto html=asset("lab/segmentation.html");
    auto data=sessions.dump();
    size_t pos=0;
    while((pos=data.find('<',pos))!=string::npos)data.replace(pos,1,"\\u003c");
    html.replace(html.find("/* SESSION */"),13,data);
    string viewer{std::istreambuf_iterator<char>(std::cin),{}};
    viewer.insert(viewer.find("</body>"),html);
    auto title=string("Censorate // PCAP terminal");
    viewer.replace(viewer.find(title),title.size(),"Censorate // Service segmentation");
    save(root+"/Segmentation.html",viewer);
}
} // namespace fixture

int main(int argc,char** argv) {
    using namespace fixture;
    try {
        if(argc==3 && string(argv[1])=="--replay"){replay(argv[2]);return 0;}
        require(argc==4 || argc==5);
        Lab lab(argv[1],argv[2],argv[3],argc==5?argv[4]:"");
        lab.serve();
        // Private lwIP threads have process lifetime. Avoid callbacks racing
        // destruction of the simulator's global queue.
        std::_Exit(0);
    }catch(const std::exception& e){
        std::cerr<<"Inconclusive service lab. "<<e.what()<<'\n';
        std::_Exit(1);
    }
}

#pragma once
// Optional Linux source, never linked to the reviewer. Observe a single
// operator-selected outbound socket while its owner is still running.
#include "../../native/endpoint_source.hpp"
#include "../../native/signer.hpp"
#include "../../native/digest.hpp"
#include <clamav.h>
#include <sstream>

namespace clam_source {
using namespace app;
using namespace nac::endpoint;
using std::to_string;
inline uint64_t micros() {
    return std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}
inline string line(const string& path) {
    std::ifstream in(path);
    string s;
    require(bool(getline(in,s)) && s.size()<=4096,"Unavailable process or device.");
    return s;
}
inline string instance(const string& proc) {
    auto stat=line(proc+"stat");
    auto pos=stat.rfind(')');
    require(pos!=string::npos);
    std::istringstream in(stat.substr(pos+1));
    string start;
    for(int i=3;i<=22;i++)require(bool(in>>start));
    return digest(line("/proc/sys/kernel/random/boot_id")+":"+proc+":"+start).substr(0,40);
}
inline string address(const string& pair) {
    require(pair.size()==13 && pair[8]==':');
    // /proc/net/tcp prints the IPv4 word in native byte order.
    in_addr a{uint32_t(std::stoul(pair.substr(0,8),nullptr,16))};
    char ip[INET_ADDRSTRLEN];
    require(a.s_addr && inet_ntop(AF_INET,&a,ip,sizeof ip));
    return string(ip)+":"+to_string(std::stoul(pair.substr(9),nullptr,16));
}
struct Socket {string local,remote,inode;bool operator==(const Socket&)const=default;};
inline Socket connection(const string& proc,const string& fd) {
    auto link=fs::read_symlink(proc+"fd/"+fd).string();
    require(link.starts_with("socket:[") && link.ends_with(']'));
    auto inode=link.substr(8,link.size()-9);
    std::ifstream table(proc+"net/tcp");
    string row;
    for(int i=0;i<16384 && getline(table,row);i++){
        std::istringstream fields(row);
        string local,remote,state,id,ignore;
        if(fields>>ignore>>local>>remote>>state>>ignore>>ignore>>ignore>>ignore>>ignore>>id && id==inode){
            // Only a socket observed in SYN_SENT establishes direction here.
            require(state=="02","Observe the initial outbound connect before it completes.");
            return {address(local),address(remote),inode};
        }
    }
    throw Error("No matching open TCP socket.");
}
class Collector {
    Signer signer;
    Json pin;
    string policy,mac,nicName;
    void verifyLocal(const string& proc,const string& local) const {
        require(fs::read_symlink(proc+"ns/net")==fs::read_symlink("/proc/self/ns/net") &&
                line("/sys/class/net/"+nicName+"/address")==mac);
        ifaddrs* list=nullptr;
        require(!getifaddrs(&list));
        std::unique_ptr<ifaddrs,decltype(&freeifaddrs)> owner(list,freeifaddrs);
        unsigned matches=0;
        for(auto p=list;p;p=p->ifa_next){
            if(!p->ifa_addr || p->ifa_addr->sa_family!=AF_INET)continue;
            char ip[INET_ADDRSTRLEN];
            auto addr=reinterpret_cast<sockaddr_in*>(p->ifa_addr);
            require(inet_ntop(AF_INET,&addr->sin_addr,ip,sizeof ip));
            if(local.starts_with(string(ip)+":")){
                require(nicName==p->ifa_name && (p->ifa_flags&IFF_UP));
                ++matches;
            }
        }
        require(matches==1,"Source address outside the enrolled interface.");
    }
    std::unique_ptr<cl_engine,decltype(&cl_engine_free)> engine{nullptr,cl_engine_free};
public:
    Collector(const string& key,const string& trustFile,const string& db,const string& nic):
        signer(key),pin(trust(ConfigFile(trustFile).bytes())) {
        require(pin.at("issuer")==signer.pin && nac::label(nic) && nic!="." && nic!="..");
        nicName=nic;
        mac=line("/sys/class/net/"+nic+"/address");
        require(pin.at("mac")==mac && pin.at("segment")=="untagged","Interface differs from enrollment.");
        require(cl_init(CL_INIT_DEFAULT)==CL_SUCCESS && db.ends_with(".ndb"));
        engine.reset(cl_engine_new());
        policy=digest(ConfigFile(db).bytes());
        unsigned count=0;
        require(engine && cl_load(db.c_str(),engine.get(),&count,CL_DB_STDOPT)==CL_SUCCESS && count &&
                cl_engine_compile(engine.get())==CL_SUCCESS && digest(ConfigFile(db).bytes())==policy,
                "Unavailable or changed ClamAV policy.");
    }
    string observe(unsigned pid,unsigned fd,uint64_t sequence,const string& challenge) const {
        require(pid>0 && sequence && sequence<=9007199254740991ull && nac::hex64(challenge));
        const auto proc="/proc/"+to_string(pid)+"/",descriptor=to_string(fd);
        auto name=line(proc+"comm"),launch=instance(proc);
        require(nac::label(name));
        int raw=open((proc+"exe").c_str(),O_RDONLY|O_CLOEXEC);
        require(raw>=0,"Executable unavailable.");
        std::unique_ptr<int,void(*)(int*)> image(&raw,[](int* f){close(*f);});
        struct stat info{};
        require(!fstat(raw,&info) && S_ISREG(info.st_mode) && info.st_size>0 && info.st_size<=16*1024*1024);
        const auto endpoint=connection(proc,descriptor);
        const auto& [local,remote,inode]=endpoint;
        const uint64_t observed=micros();
        verifyLocal(proc,local);
        string bytes(info.st_size,'\0');
        require(pread(raw,bytes.data(),bytes.size(),0)==info.st_size);
        auto hash=digest(bytes);
        const char* signature=nullptr;
        cl_scan_options options{};
        auto rc=cl_scandesc(raw,nullptr,&signature,nullptr,engine.get(),&options);
        const uint64_t scanned=micros();
        require(rc==CL_CLEAN || (rc==CL_VIRUS && signature),"ClamAV scan failed.");
        string rule=rc==CL_VIRUS?signature:"No match";
        struct stat after{};
        require(!stat((proc+"exe").c_str(),&after) && info.st_dev==after.st_dev && info.st_ino==after.st_ino &&
                name==line(proc+"comm") && launch==instance(proc) &&
                connection(proc,descriptor)==endpoint &&
                scanned>=observed && scanned-observed<alertUs && nac::label(rule),
                "Ambiguous process, clock or result.");
        verifyLocal(proc,local);
        Json socket={{"instance",launch},{"process",name},{"mac",mac},{"segment",pin.at("segment")}};
        Json detection=socket;
        socket.update({{"transport","TCP"},{"local",local},{"remote",remote},{"us",observed},{"id","socket-"+to_string(sequence)}});
        detection.update({{"verdict",rc==CL_VIRUS?"malicious":"benign"},{"us",scanned},{"id","scan-"+to_string(sequence)}});
        Json batch={{"schema","censorate.endpoint.v1"},{"source",pin.at("source")},{"site",pin.at("site")},
                    {"connections",Json::array({socket})},{"detections",Json::array({detection})}};
        validateBatch(batch);
        Json report={{"schema","censorate.endpoint-report.v1"},{"batch",batch},{"sequence",sequence},
            {"challenge",challenge},{"issuedUs",micros()},{"asset",pin.at("asset")},{"imageSha256",hash},
            {"engine",string("ClamAV ")+cl_retver()},{"rule",rule},{"policySha256",policy}};
        return signer.sign(report.dump());
    }
};
}

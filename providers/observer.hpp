#pragma once
// Optional Linux source, never linked to the reviewer. Observe a single
// operator-selected outbound socket while its owner is still running.
#include "evidence.hpp"
#include "../native/digest.hpp"
#include <sstream>

namespace provider {
using namespace app;
using namespace nac::endpoint;
using std::to_string;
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
class LinuxObserver {
    string mac,nicName;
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
public:
    explicit LinuxObserver(const string& nic):nicName(nic) {
        require(nac::label(nic) && nic!="." && nic!="..");
        mac=line("/sys/class/net/"+nic+"/address");
        require(nac::mac(mac));
    }
    const string& sender() const {return mac;}
    struct Sample { Connection socket; string imageSha256; uint64_t inspectedUs; };

    // An optional synchronous scan must use the same bytes as the image hash.
    // Recheck the owner, open descriptor and interface before releasing facts.
    template<class Inspect>
    Sample sample(unsigned pid,unsigned fd,uint64_t sequence,Inspect inspect) const {
        require(pid>0);
        timeUs(sequence);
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
        inspect(bytes);
        const uint64_t scanned=micros();
        struct stat after{};
        require(!stat((proc+"exe").c_str(),&after) && info.st_dev==after.st_dev && info.st_ino==after.st_ino &&
                name==line(proc+"comm") && launch==instance(proc) &&
                connection(proc,descriptor)==endpoint &&
                scanned>=observed && scanned-observed<alertUs,
                "Ambiguous process, clock or result.");
        verifyLocal(proc,local);
        const ProcessRef owner{mac,"untagged",name,launch};
        return {{"socket-"+to_string(sequence),observed,owner,"TCP",local,remote},hash,scanned};
    }
};
}

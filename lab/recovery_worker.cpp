// Linux private lab worker. The only transport is a pipe to the fixed
// simulator. A fresh process always starts with zero send permissions.
#include "../controller/recovery.hpp"
#include <openssl/sha.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include <iostream>

namespace {
using namespace recovery;
string digest(const string& input) {
    unsigned char bytes[32];
    require(SHA256(reinterpret_cast<const unsigned char*>(input.data()),input.size(),bytes)!=nullptr);
    string out;
    for(auto b:bytes) {
        out+="0123456789abcdef"[b>>4];
        out+="0123456789abcdef"[b&15];
    }
    return out;
}
struct File {
    int fd;
    explicit File(int fd):fd(fd){require(fd>=0,"Cannot open journal or directory.");}
    File(const File&)=delete;
    ~File(){close(fd);}
};
constexpr const char *name="transaction.json";
void safe(int fd,bool directory) {
    struct stat st{};
    require(!fstat(fd,&st) && st.st_uid==geteuid() && !(st.st_mode&077) &&
            (directory ? S_ISDIR(st.st_mode) : S_ISREG(st.st_mode) && st.st_nlink==1),
            "Use a private, operator-owned journal directory and regular file.");
}
Json load(int dir) {
    File file(openat(dir,name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC));
    safe(file.fd,false);
    string raw;
    char buf[4096];
    for(;;) {
        auto n=read(file.fd,buf,sizeof buf);
        require(n>=0 && raw.size()+n<=nac::max_file);
        if(!n)break;
        raw.append(buf,n);
    }
    return parse(raw);
}
void commit(int dir,const Json& doc) {
    string raw=doc.dump()+"\n";
    require(raw.size()<=nac::max_file);
    // Never read or overwrite an abandoned pre-rename file.
    auto staging=".pending."+std::to_string(getpid());
    File file(openat(dir,staging.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600));
    size_t pos=0;
    while(pos<raw.size()){
        auto n=write(file.fd,raw.data()+pos,raw.size()-pos);
        require(n>0,"Journal write failed.");
        pos+=n;
    }
    require(!fsync(file.fd) && !renameat(dir,staging.c_str(),dir,name) && !fsync(dir),
            "Journal commit failed. Stop for reconciliation.");
}
bool next(string& line) {
    line.clear();
    char c;
    while(std::cin.get(c)){
        if(c=='\n')return true;
        require(line.size()<16384);
        line+=c;
    }
    require(line.empty(),"Incomplete request.");
    return false;
}
void notify(const Transaction& tx,bool send=false) {
    auto row=tx.summary();
    row["send"]=send ? Json(tx.operation=="quarantine"?restricted:prior) : Json(nullptr);
    std::cout<<row.dump()<<std::endl;
}
} // namespace

int main(int argc,char** argv) {
    using namespace recovery;
    try {
        require(argc==3 && (string(argv[1])=="create" || string(argv[1])=="resume"),
                "Expected create or resume and a private lab directory.");
        File dir(open(argv[2],O_DIRECTORY|O_NOFOLLOW|O_RDONLY|O_CLOEXEC));
        safe(dir.fd,true);
        require(!flock(dir.fd,LOCK_EX|LOCK_NB),"Another recovery worker owns this directory.");
        bool creating=string(argv[1])=="create";
        string line;
        Json doc;
        if(creating) {
            struct stat st{};
            require(fstatat(dir.fd,name,&st,AT_SYMLINK_NOFOLLOW) && errno==ENOENT,"Transaction already exists.");
            require(next(line));
            doc=seal({{"schema","censorate.recovery.v1"},{"approval",parse(line)},{"events",Json::array()}},digest);
        }else doc=load(dir.fd);
        auto tx=replay(doc,digest);
        if(creating)commit(dir.fd,doc);
        notify(tx);
        bool restarted=!creating && tx.state!="ready";
        while(next(line)){
            auto e=parse(line);
            auto& events=doc.at("journal").at("events");
            require(events.size()<maxEvents,"Journal full. Operator review required.");
            const string kind=e.at("kind");
            if(restarted)require(kind=="verify","Restart requires fresh independent verification.");
            tx.apply(e);
            events.push_back(e);
            doc=seal(doc.at("journal"),digest);
            commit(dir.fd,doc);
            restarted=false;
            // Only the process that just durably committed a NEW intent can
            // tell the harness to dispatch it. A replay never emits a send.
            notify(tx,kind=="intent");
        }
        return 0;
    }catch(const Json::exception&){
        std::cerr<<"Recovery worker stopped: Invalid journal or request.\n";
        return 1;
    }catch(const std::exception& e){
        std::cerr<<"Recovery worker stopped: "<<e.what()<<'\n';
        return 1;
    }
}

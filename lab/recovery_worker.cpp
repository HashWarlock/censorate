// Linux private lab worker. The only transport is a pipe to the fixed
// simulator. A fresh process always starts with zero send permissions.
#include "journal.hpp"
#include "../native/digest.hpp"

namespace {
using namespace journal;
using app::digest;
constexpr auto name="transaction.json";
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
        }else doc=load(dir.fd,name);
        auto tx=replay(doc,digest);
        if(creating)commit(dir.fd,name,doc);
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
            commit(dir.fd,name,doc);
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

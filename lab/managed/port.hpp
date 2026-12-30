#pragma once
// Private QEMU stream backend (32-bit big-endian frame lengths). Refuse
// every location except the guest's two per-run workspace Unix sockets.
#include <sys/un.h>
#include <sys/socket.h>
#include <poll.h>
#include <cerrno>
#include <thread>

namespace fixture {
struct ManagedPort {
    using Json=services::Json;
    using string=services::string;
    using Bytes=std::vector<unsigned char>;
    int control,wire;
    Json boot,report;

    static int channel(const string& dir,const string& name){
        using services::require;
        auto root=std::filesystem::canonical(dir);
        require(root.parent_path()==std::filesystem::canonical("build") && root.filename().string().starts_with("vm-"));
        auto path=root/name;
        for(int i=0;i<300 && !std::filesystem::exists(path);++i)
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        sockaddr_un a{};
        require(path.string().size()<sizeof(a.sun_path) && std::filesystem::is_socket(std::filesystem::symlink_status(path)));
        a.sun_family=AF_UNIX;
        std::copy_n(path.c_str(),path.string().size(),a.sun_path);
        // A QEMU Unix socket can be visible between bind and listen.
        // Only retry initial connection, never replay a guest operation.
        for(int i=0;i<300;++i) {
            int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);
            timeval timeout{25,0};
            require(fd>=0 && !setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout)) &&
                    !setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout)),"Guest socket unavailable.");
            if(!connect(fd,(sockaddr*)&a,sizeof a))return fd;
            const auto error=errno;
            close(fd);
            require(error==ECONNREFUSED || error==ENOENT,"Guest connection failed.");
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        throw std::runtime_error("Guest channel did not start listening.");
    }
    explicit ManagedPort(const string& dir):control(channel(dir,"mgmt")),wire(channel(dir,"wire")),boot(response()){
        services::require(boot.contains("linux") && boot.contains("scanner"),"No endpoint agent.");
    }
    ~ManagedPort(){close(control);close(wire);}
    static bool readable(int fd){
        pollfd p{fd,POLLIN,0};
        int n=poll(&p,1,0);
        services::require(n>=0);
        return n;
    }
    bool pending()const{return readable(control);}
    Json response()const{
        string s;
        char c;
        for(;;){
            services::require(recv(control,&c,1,0)==1 && s.size()<8192,"Guest agent unavailable.");
            if(c=='\n')return recovery::parse(s);
            s+=c;
        }
    }
    void start(int port,bool lookup,const string& challenge,uint64_t us) {
        services::require(nac::hex64(challenge));
        auto line=Json{{"port",port},{"lookup",lookup},{"challenge",challenge},{"us",us}}.dump()+"\n";
        services::require(send(control,line.data(),line.size(),MSG_NOSIGNAL)==ssize_t(line.size()));
    }
    Bytes receive()const {
        if(!readable(wire))return {};
        uint32_t n;
        services::require(recv(wire,&n,4,MSG_WAITALL)==4,"Guest NIC disconnected.");
        n=ntohl(n);
        services::require(n>=14 && n<=1600);
        Bytes bytes(n);
        services::require(recv(wire,bytes.data(),n,MSG_WAITALL)==n && bytes[11]==17,"Unexpected guest frame.");
        return bytes;
    }
    void deliver(const Bytes& b)const {
        uint32_t n=htonl(b.size());
        services::require(send(wire,&n,4,MSG_NOSIGNAL)==4 && send(wire,b.data(),b.size(),MSG_NOSIGNAL)==ssize_t(b.size()));
    }
};
}

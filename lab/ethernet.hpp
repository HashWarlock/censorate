#pragma once
// Four private lwIP instances. Their only route is an in-process queue
// serviced by the supervisor's checked dummy-switch relay.
#include "../native/segmentation.hpp"
#include <chrono>
#include <condition_variable>
#include <deque>
#include <dlfcn.h>
#include <iostream>
#include <sys/socket.h>
#include <poll.h>
#include "managed/port.hpp"

namespace fixture {
using namespace services;
using namespace std::chrono_literals;
using Clock=std::chrono::steady_clock;
using Bytes=std::vector<unsigned char>;
inline Json next() {
    string raw;
    require(bool(std::getline(std::cin,raw)),"Supervisor disconnected.");
    return recovery::parse(raw);
}
inline void send(const Json& message) { std::cout<<message.dump()<<std::endl; }
inline uint64_t stamp() {
    return std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}
struct Frame { int station; Bytes bytes; };
inline std::mutex mutex;
inline std::condition_variable ready;
inline std::deque<Frame> queue;
template<int station> void transmit(const void* data,int length) {
    auto p=static_cast<const unsigned char*>(data);
    std::lock_guard lock(mutex);
    queue.push_back({station,Bytes(p,p+length)});
    ready.notify_one();
}
// Each copy owns one lwIP TCP/IP thread. Keep loaded until process exit.
struct Host {
    void* lib;
    template<typename R,typename... A> R call(const char* name,A... args) {
        auto fn=reinterpret_cast<R(*)(A...)>(dlsym(lib,name));
        require(fn!=nullptr,"Missing private stack function.");
        return fn(args...);
    }
    template<int station> void start(int ip,const string& dir) {
        string path=dir+"/station-"+to_string(station)+".so";
        std::filesystem::copy_file(app::bin/"host.so",path);
        lib=dlopen(path.c_str(),RTLD_LOCAL|RTLD_NOW);
        require(lib,"Unable to create private station.");
        call<void>("start_station",ip,(unsigned char)station,transmit<station>);
    }
};
struct Socket {
    Host& host;
    int fd;
    explicit Socket(Host& h,int peer=-1):host(h),fd(peer<0?h.call<int>("open_fd",0):peer) {
        require(fd>=0 && !host.call<int>("nonblocking",fd),"Cannot open virtual socket.");
    }
    Socket(const Socket&)=delete;
    void close() {
        if(fd>=0) {require(host.call<int>("lwip_close",fd)==0);fd=-1;}
    }
    ~Socket(){if(fd>=0)host.call<int>("lwip_close",fd);}
    void write(const string& data) {
        require(host.call<int>("send_data",fd,data.c_str(),int(data.size()))==int(data.size()),"Short write.");
    }
    int read(char* dst,int len) {
        int count=host.call<int>("read_data",fd,dst,len);
        require(count>=0 || errno==EAGAIN || errno==EWOULDBLOCK,"Read error.");
        return count;
    }
};
struct Network {
    std::map<int,Host> hosts;
    std::map<int,Socket> listeners;
    std::vector<std::unique_ptr<Socket>> isolatedPeers;
    unsigned frames=0;
    string pcap;
    Json last;
    Json sockets=Json::array();
    Host& server=hosts[20];
    ManagedPort* guest=nullptr;

    void u32(uint32_t v) {for(int i=0;i<4;++i)pcap+=char(v>>(8*i));}
    unsigned record(const Bytes& bytes) {
        auto now=stamp();
        u32(now/1000000); u32(now%1000000); u32(bytes.size()); u32(bytes.size());
        pcap.append(reinterpret_cast<const char*>(bytes.data()),bytes.size());
        require(pcap.size()<=nac::max_file && frames<1024,"Capture limit reached.");
        return ++frames;
    }
    explicit Network(const string& dir,ManagedPort* managed=nullptr):guest(managed) {
        for(unsigned v:{0xa1b2c3d4u,0x00040002u,0u,0u,65535u,1u})u32(v);
        server.start<20>(20,dir);
        if(!guest)hosts[17].start<17>(41,dir);
        hosts[34].start<34>(10,dir);
        hosts[35].start<35>(35,dir);
        for(int port:{print,finance,fix}) {
            int fd=listeners.try_emplace(port,server).first->second.fd;
            require(!server.call<int>("address_fd",fd,port,1) && !server.call<int>("lwip_listen",fd,1));
        }
    }
    bool relay(std::chrono::milliseconds wait) {
        std::unique_lock l(mutex);
        if(guest) {
            auto end=Clock::now()+wait;
            while(queue.empty()){
                l.unlock();
                auto bytes=guest->receive();
                l.lock();
                if(!bytes.empty()){queue.push_back({17,std::move(bytes)});break;}
                if(Clock::now()>=end)return false;
                ready.wait_for(l,1ms,[]{return !queue.empty();});
            }
        }else if(!ready.wait_for(l,wait,[]{return !queue.empty();}))return false;
        auto [station,bytes]=std::move(queue.front());
        queue.pop_front();
        l.unlock();
        auto id=record(bytes);
        send({{"station",station},{"bytes",bytes}});
        auto reply=next();
        for(auto& receiver:reply.at("egress")) {
            if(guest && receiver==17)guest->deliver(bytes);
            else require(!hosts.at(receiver.get<int>()).call<int>("deliver",static_cast<const void*>(bytes.data()),int(bytes.size())));
        }
        if(!reply.at("counter").empty())last={{"syn",id},{"counter",reply.at("counter")}};
        return true;
    }
    template<class F> void pump(F done) {
        auto until=Clock::now()+5s;
        while(!done()) {require(Clock::now()<until,"Virtual service timeout.");relay(3ms);}
    }
    void drain() {
        auto end=Clock::now()+5s;
        while(relay(60ms))require(Clock::now()<end,"Virtual wire did not settle.");
    }
    string receive(Socket& s,size_t n) {
        string data(n,'\0');
        size_t len=0;
        pump([&]{
            auto got=s.read(data.data()+len,int(n-len));
            require(got!=0,"Unexpected virtual EOF.");
            if(got>0)len+=got;
            return len==n;
        });
        return data;
    }
    struct Stream {
        Socket client;
        std::unique_ptr<Socket> peer;
        Json syn;
        Stream(Network& net,const Path& path):client(net.hosts.at(path.station)) {
            auto& server=net.server;
            int listener=net.listeners.at(path.port).fd;
            auto accept=[&]{return server.call<int>("accept_fd",listener);};
            net.last=nullptr;
            require(client.host.call<int>("address_fd",client.fd,path.port,0)==-1 && errno==EINPROGRESS);
            const auto started=stamp();
            int port=client.host.call<int>("local_port",client.fd);
            require(port>0 && port<=65535,"Cannot read lab source port.");
            net.sockets.push_back({{"us",started},{"station",path.station},{"ip",path.ip},
                {"localPort",port},{"service",path.port}});
            net.pump([&]{return !net.last.is_null();});
            syn=net.last;
            if(syn.at("counter").at("action")=="drop"){
                require(accept()<0 && (errno==EWOULDBLOCK || errno==EAGAIN),"Unexpected egress.");
                return;
            }
            int fd;
            net.pump([&]{fd=accept();return fd>=0;});
            peer=std::make_unique<Socket>(server,fd);
        }
    };
    Json managedTransfer(const Path& path,bool lookup,Applications& apps,const string& challenge) {
        require(guest && path.station==17);
        last=nullptr;
        guest->start(path.port,lookup,challenge,stamp());
        pump([&]{return !last.is_null();});
        auto trial=last;
        const int listener=listeners.at(path.port).fd;
        auto accept=[&]{return server.call<int>("accept_fd",listener);};
        if(trial.at("counter").at("action")=="drop") {
            require(accept()<0 && (errno==EWOULDBLOCK || errno==EAGAIN),"Unexpected guest egress.");
        }else{
            int fd;
            pump([&]{fd=accept();return fd>=0;});
            Socket peer(server,fd);
            auto bytes=receive(peer,request(path.port,lookup).size());
            auto reply=apps.serve(path.port,bytes);
            require(!reply.empty());
            peer.write(reply);
            // Flush the data frame before closing the connection.
            drain();
        }
        pump([&]{return guest->pending();});
        auto result=guest->response();
        trial["received"]=result.at("received");
        if(path.port==finance)guest->report=result.at("report");
        return trial;
    }
    Json transfer(const Path& path,const string& request,Applications& apps) {
        Stream flow(*this,path);
        string received;
        if(flow.peer) {
            flow.client.write(request);
            auto bytes=receive(*flow.peer,request.size());
            auto reply=apps.serve(path.port,bytes);
            if(path.port==fix && (apps.scenario=="missing" || apps.scenario=="late")) {
                // Observe the socket through the entire deadline before either
                // closing silently or delivering a real late response.
                auto end=Clock::now()+std::chrono::microseconds(deadlineUs)+100ms;
                char c;
                while(Clock::now()<end) {
                    require(flow.client.read(&c,1)<0,"Unexpected early reply.");
                    relay(5ms);
                }
            }
            if(!reply.empty()){
                flow.peer->write(reply);
                received=receive(flow.client,reply.size());
            }
        }
        flow.syn["received"]=received;
        return flow.syn;
    }
};
} // namespace fixture

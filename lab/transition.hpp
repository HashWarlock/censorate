#pragma once
#include "ethernet.hpp"
#include <atomic>

namespace fixture {
// Send a continuous sequence of five-path rounds across the two OpenFlow
// updates. Only the private switch descriptors inherited from the supervisor
// participate. Never deliver these SYNs to the application stacks.
inline void checksum(Bytes& b,unsigned start,unsigned at,unsigned sum=0) {
    for(auto i=start;i<b.size();i+=2)sum+=b[i]*256+b[i+1];
    while(sum>>16)sum=(sum&65535)+(sum>>16);
    b[at]=~sum>>8;b[at+1]=~sum;
}
inline Bytes probe(const Path& p,unsigned round) {
    Bytes frame{2,0,0,0,0,20, 2,0,0,0,0,(unsigned char)p.station, 8,0,
                69,0,0,40, 0,0,0,0, 64,6,0,0, 192,0,2,(unsigned char)p.ip, 192,0,2,20};
    checksum(frame,14,24);
    frame.insert(frame.end(),{0x40,(unsigned char)round,(unsigned char)(p.port>>8),(unsigned char)p.port,
                 0,0,0,1,0,0,0,0,80,2,32,0,0,0,0,0});
    checksum(frame,26,50,6+20);
    return frame;
}
struct Monitor {
    Network& wire;
    std::map<int,int> ports;
    unsigned base;
    Json rounds=Json::array();
    std::atomic<unsigned> count=0;
    std::exception_ptr failure;
    void burst() {
        unsigned n=rounds.size();
        require(n<75,"Transition time limit.");
        for(auto& path:paths) {
            auto data=probe(path,base+n);
            auto id=wire.record(data);
            if(!n && path.port==print && path.station==17)first=id;
            Bytes msg{0,(unsigned char)data.size()};
            msg.insert(msg.end(),data.begin(),data.end());
            require(::send(ports.at(path.station),msg.data(),msg.size(),MSG_NOSIGNAL)==ssize_t(msg.size()));
        }
        rounds.push_back(0u);
        collect(20ms);
        count.store(n+1);
    }
    // Match by round and path even when the switch batches output. A late
    // egress belongs to its original ingress, never to the next round.
    void collect(std::chrono::milliseconds duration) {
        auto until=Clock::now()+duration;
        pollfd server{ports.at(20),POLLIN,0};
        while(Clock::now()<until) {
            auto remaining=std::max(0,int(1+std::chrono::duration_cast<std::chrono::milliseconds>(until-Clock::now()).count()));
            int rc=poll(&server,1,remaining);
            require(rc>=0);
            if(!rc)break;
            unsigned char hdr[2];
            require(recv(server.fd,hdr,2,MSG_WAITALL)==2 && !hdr[0] && hdr[1]>=54);
            Bytes frame(hdr[1]);
            require(recv(server.fd,frame.data(),frame.size(),MSG_WAITALL)==ssize_t(frame.size()));
            require(frame[35]>=base && frame[35]-base<rounds.size(),"Unrelated egress.");
            auto& row=rounds.at(frame[35]-base);
            unsigned mask=row;
            bool matched=false;
            for(unsigned i=0;i<paths.size();++i) {
                auto expected=probe(paths[i],frame[35]);
                if(!std::equal(expected.begin(),expected.end(),frame.begin()))continue;
                require(!(mask&(1u<<i)),"Duplicate probe egress.");
                row=mask|(1u<<i);matched=true;
            }
            require(matched,"Unexpected transition egress.");
        }
    }
    unsigned first=0;
    std::jthread thread;
    Monitor(Network& net,const std::map<int,int>& sockets,unsigned offset):
        wire(net),ports(sockets),base(offset),thread([this](std::stop_token stop){
            try {while(!stop.stop_requested())burst();}
            catch(...) {failure=std::current_exception();count=1000;}
        }){}
    unsigned sample() {
        const unsigned target=count.load()+3;
        for(;;) {
            unsigned now=count.load();
            if(now==1000)std::rethrow_exception(failure);
            if(now>=target)return now;
            std::this_thread::sleep_for(1ms);
        }
    }
    void finish(){
        thread.request_stop();thread.join();
        if(failure)std::rethrow_exception(failure);
    }
};

inline Json transition(Network& net,const std::map<int,int>& ports,bool restore) {
    const auto& old=paths[restore?4:0];
    Network::Stream stream(net,old);
    require(bool(stream.peer),"Prior session did not open.");
    net.drain();
    require(!stream.client.host.call<int>("abort_on_close",stream.client.fd));
    send({{"ready",true}});
    auto before=next();
    Monitor monitor(net,ports,restore?100:0);
    auto start=monitor.sample();
    send({{"close",true}});
    require(next().at("closed")==true);
    auto closeAck=monitor.count.load();
    auto closed=monitor.sample();
    send({{"open",true}});
    require(next().at("opened")==true);
    auto openAck=monitor.count.load();
    monitor.sample();
    monitor.finish();
    send({{"rounds",monitor.rounds.size()}});
    auto after=next();
    monitor.collect(60ms);
    // A real request on the already established socket must hit the newly
    // closed rule. Abort locally so later restoration cannot retry these bytes.
    net.last=nullptr;
    stream.client.write(request(old.port,restore));
    net.pump([&]{return !net.last.is_null();});
    const auto attempt=net.last;
    char byte;
    require(attempt.at("counter").at("action")=="drop" && stream.peer->read(&byte,1)<0,
            "Existing stream crossed the role boundary.");
    // The blocked client reset also cannot reach the server. Keep this idle
    // peer until lab teardown, avoiding FIN retries from the old service.
    net.isolatedPeers.push_back(std::move(stream.peer));
    stream.client.close();
    net.drain();
    return {{"syn",stream.syn.at("syn")},{"connect",stream.syn.at("counter")},
            {"first",monitor.first},{"before",before},{"after",after},{"masks",monitor.rounds},
            {"start",start},{"closeAck",closeAck},{"closed",closed},{"openAck",openAck},{"request",attempt.at("syn")},{"counter",attempt.at("counter")}};
}
} // namespace fixture

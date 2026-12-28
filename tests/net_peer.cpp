// Socket workloads for two disposable containers on an internal test bridge.
// No raw sockets, external hosts, configurable ports or product dependencies.
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <unistd.h>
#include <array>
#include <charconv>
#include <chrono>
#include <iomanip>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
using namespace std::chrono_literals;
using std::string;
using Clock=std::chrono::steady_clock;
constexpr unsigned port=18443, rate=4000;
constexpr size_t size=512;
static void check(bool ok) { if (!ok) throw std::runtime_error("test peer failed"); }

static int endpoint(bool udp, const char* address=nullptr) {
    sockaddr_in a{};
    a.sin_family=AF_INET;
    a.sin_port=htons(port);
    int fd=socket(AF_INET,udp?SOCK_DGRAM:SOCK_STREAM,0);
    check(fd>=0);
    if (!address) {
        check(!bind(fd,reinterpret_cast<sockaddr*>(&a),sizeof a));
        if (!udp) check(!listen(fd,4));
    } else {
        check(inet_pton(AF_INET,address,&a.sin_addr)==1);
        check(!connect(fd,reinterpret_cast<sockaddr*>(&a),sizeof a));
    }
    return fd;
}

static void write_all(int fd,const string& text) {
    size_t pos=0;
    while (pos<text.size()) {
        auto n=send(fd,text.data()+pos,text.size()-pos,MSG_NOSIGNAL);
        check(n>0);
        pos+=n;
    }
}
static string read_headers(int fd) {
    string msg;
    timeval t{3,0};
    check(!setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof t));
    while (msg.find("\r\n\r\n")==string::npos) {
        char buf[512];
        auto n=recv(fd,buf,sizeof buf,0);
        check(n>0 && msg.size()<4096);
        msg.append(buf,n);
    }
    return msg;
}

static void serve() {
    int udp=endpoint(true),tcp=endpoint(false);
    int bytes=4*1024*1024;
    check(!setsockopt(udp,SOL_SOCKET,SO_RCVBUF,&bytes,sizeof bytes));
    pollfd p[]={{udp,POLLIN,0},{tcp,POLLIN,0}};
    uint32_t received=0,expected=0,gaps=0,receipts=0;
    std::cout<<"ready"<<std::endl;
    for (;;) {
        check(poll(p,2,-1)>0);
        if (p[0].revents&POLLIN) {
            std::array<char,2048> b;
            auto n=recv(udp,b.data(),b.size(),0);
            if (n==size && !std::memcmp(b.data(),"lab-",4)) {
                uint32_t seq;
                std::memcpy(&seq,b.data()+4,4);
                if (seq!=expected) ++gaps;
                expected=seq+1;
                ++received;
            }
        }
        if (p[1].revents&POLLIN) {
            int conn=accept(tcp,nullptr,nullptr);
            check(conn>=0);
            auto request=read_headers(conn);
            string status=request.starts_with("GET /missing ")?"404 Not Found":"200 OK";
            string body;
            if (request.starts_with("GET /v2/receipts/1042 ")) {
                if (++receipts<=3) status="503 Service Unavailable";
                else body=R"({"order":"1042","receipt":"issued"})";
            }
            write_all(conn,"HTTP/1.1 "+status+"\r\nX-Counts: "+std::to_string(received)+" "+
                      std::to_string(gaps)+"\r\nContent-Length: "+std::to_string(body.size())+
                      "\r\nConnection: close\r\n\r\n"+body);
            if (request.starts_with("GET /counts ")) received=expected=gaps=0;
            close(conn);
        }
    }
}
int main(int argc,char** argv) {
    try {
        check(argc>=2 && argc<=4);
        string mode=argv[1];
        if (mode=="serve") {serve();return 0;}
        check(argc==3 || (argc==4 && (mode=="steady" || mode=="bursts")));
        if (argc==4 || mode=="load" || mode=="smoke" || mode=="burst") {
            unsigned seconds=mode=="load"?30:2;
            if (argc==4) {
                in_addr address{};
                check(inet_pton(AF_INET,argv[2],&address)==1);
                auto ip=ntohl(address.s_addr);
                check(ip>>24==10 || ip>>20==0xac1 || ip>>16==0xc0a8);
                string duration=argv[3];
                auto end=duration.data()+duration.size();
                auto r=std::from_chars(duration.data(),end,seconds);
                check(r.ec==std::errc{} && r.ptr==end && seconds>=1 && seconds<=3600);
            }
            int fd=endpoint(true,argv[2]);
            unsigned total=rate*seconds;
            unsigned batch=(mode=="burst" || mode=="bursts")?200:4;
            auto start=Clock::now();
            std::array<char,size> body{'l','a','b','-'};
            for (uint32_t i=0;i<total;++i) {
                if (i%batch==0) std::this_thread::sleep_until(start+std::chrono::microseconds(1000000LL*i/rate));
                std::memcpy(body.data()+4,&i,4);
                check(send(fd,body.data(),body.size(),0)==ssize_t(body.size()));
            }
            std::this_thread::sleep_until(start+std::chrono::seconds(seconds));
            std::cout<<std::setprecision(12)<<total<<" "<<std::chrono::duration<double>(Clock::now()-start).count()<<"\n";
            close(fd);
        } else {
            bool incident=mode=="receipt" || mode=="health";
            check(mode=="http" || mode=="counts" || incident);
            if (incident) {
                in_addr a{};
                check(inet_pton(AF_INET,argv[2],&a)==1);
                auto ip=ntohl(a.s_addr);
                check(ip>>24==10 || ip>>20==0xac1 || ip>>16==0xc0a8);
            }
            int fd=endpoint(false,argv[2]),on=1;
            check(!setsockopt(fd,IPPROTO_TCP,TCP_NODELAY,&on,sizeof on));
            if (incident) {
                if (mode=="receipt") {
                    write_all(fd,"GET /v2/");
                    std::this_thread::sleep_for(45ms);
                    write_all(fd,"receipts/");
                    std::this_thread::sleep_for(45ms);
                    write_all(fd,"1042 HTTP/1.1\r\nHost: tickets.test\r\n\r\n");
                } else write_all(fd,"GET /health HTTP/1.1\r\nHost: tickets.test\r\n\r\n");
                auto msg=read_headers(fd);
                char buf[512];
                while (true) {
                    auto n=recv(fd,buf,sizeof buf,0);
                    check(n>=0 && msg.size()<4096);
                    if (!n) break;
                    msg.append(buf,n);
                }
                close(fd);
                std::cout<<msg.substr(0,msg.find("\r\n"))<<'\n'<<msg.substr(msg.find("\r\n\r\n")+4)<<'\n';
                return 0;
            }
            if (mode=="http") {
                write_all(fd,"GET /");
                std::this_thread::sleep_for(45ms);
                write_all(fd,"miss");
                std::this_thread::sleep_for(45ms);
                write_all(fd,"ing HTTP/1.1\r\nHost: lab.test\r\n\r\n");
            } else write_all(fd,"GET /counts HTTP/1.1\r\nHost: lab.test\r\n\r\n");
            auto reply=read_headers(fd);
            check(reply.starts_with(mode=="http"?"HTTP/1.1 404":"HTTP/1.1 200"));
            auto pos=reply.find("X-Counts: ");
            check(pos!=string::npos);
            std::cout<<reply.substr(pos+10,reply.find("\r\n",pos)-pos-10)<<"\n";
            close(fd);
        }
        return 0;
    } catch (const std::exception& e) {
        std::cerr<<e.what()<<'\n';
        return 1;
    }
}

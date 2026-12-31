// Guest only. Relay a bounded EAP exchange between the test supplicant
// on guest loopback and a dedicated virtual serial channel. No routed NIC.
#include <arpa/inet.h>
#include <unistd.h>
#include <array>
#include <cstdio>

int main(){
    alarm(18);
    int fd=socket(AF_INET,SOCK_DGRAM,0);
    sockaddr_in addr{};
    addr.sin_family=AF_INET;
    addr.sin_port=htons(1812);
    addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    if(fd<0 || bind(fd,reinterpret_cast<sockaddr*>(&addr),sizeof addr))return 1;
    auto ready=std::fopen("/tmp/ready","w");
    if(!ready || std::fclose(ready))return 1;
    auto size=[](const auto& p){return (p[2]<<8)+p[3];};
    for(int i=0;i<32;++i){
        std::array<unsigned char,4097> p{};
        socklen_t len=sizeof addr;
        auto peer=reinterpret_cast<sockaddr*>(&addr);
        auto n=recvfrom(fd,p.data(),p.size(),0,peer,&len);
        if(n<20 || n>4096 || p[0]!=1 || n!=size(p) || addr.sin_addr.s_addr!=htonl(INADDR_LOOPBACK))return 1;
        auto id=p[1];
        if(write(1,p.data(),n)!=n)return 1;
        int count=0;
        while(count<4 || count<size(p)){
            auto need=count<4?4:size(p);
            if(need>4096)return 1;
            auto got=read(0,p.data()+count,need-count);
            if(got<=0)return 1;
            count+=got;
        }
        if(count<20 || p[1]!=id || sendto(fd,p.data(),count,0,peer,len)!=count)return 1;
        if(p[0]==2 || p[0]==3)return 0;
        if(p[0]!=11)return 1;
    }
    return 1;
}

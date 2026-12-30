// Harmless test client inside the disposable guest. Connect only to the
// three isolated services. The agent inspects the child's kernel socket.
#include "../../controller/services.hpp"
#include <arpa/inet.h>
#include <poll.h>
#include <fcntl.h>
#include <unistd.h>
#include <iostream>
int main(int argc,char** argv) {
    using namespace services;
    if(argc!=3 || getuid()!=1001)return 1;
    int port=std::stoi(argv[1]);
    auto bytes=request(port,string(argv[2])=="check");
    int fd=socket(AF_INET,SOCK_STREAM|SOCK_NONBLOCK,0);
    sockaddr_in addr{};
    addr.sin_family=AF_INET;
    addr.sin_addr.s_addr=htonl(0xc0000214);
    addr.sin_port=htons(port);
    if(fd<0 || connect(fd,(sockaddr*)&addr,sizeof(addr))!=-1 || errno!=EINPROGRESS)return 2;
    std::cout<<fd<<std::endl;
    pollfd p{fd,POLLOUT,0};
    int ready=poll(&p,1,550);
    if(!ready){close(fd);return 0;}
    if(ready<0 || fcntl(fd,F_SETFL,0)<0 || write(fd,bytes.data(),bytes.size())!=ssize_t(bytes.size()))return 3;
    timeval timeout{2,0};
    if(setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout)))return 4;
    char data[1024];
    for(;;){
        auto n=read(fd,data,sizeof(data));
        if(n<0)return 5;
        if(!n)break;
        std::cout.write(data,n);
    }
    close(fd);
    return 0;
}

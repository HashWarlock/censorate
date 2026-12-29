#pragma once
// Private Linux transaction storage shared by the two isolated lab workers.
#include "../controller/recovery.hpp"
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include <iostream>

namespace journal {
using namespace recovery;
struct File {
    int fd;
    explicit File(int fd):fd(fd){require(fd>=0,"Cannot open journal or directory.");}
    File(const File&)=delete;
    ~File(){close(fd);}
};
inline void safe(int fd,bool directory) {
    struct stat st{};
    require(!fstat(fd,&st) && st.st_uid==geteuid() && !(st.st_mode&077) &&
            (directory ? S_ISDIR(st.st_mode) : S_ISREG(st.st_mode) && st.st_nlink==1),
            "Use a private, operator-owned journal directory and regular file.");
}
inline Json load(int dir,const char* name) {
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
inline void commit(int dir,const char* name,const Json& doc) {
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
inline bool next(string& line) {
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
} // namespace journal

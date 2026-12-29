#pragma once
#include "host.hpp"
#include "nac.hpp"
#include <sys/stat.h>
#ifdef __linux__
#include <sys/file.h>
#endif

namespace app {
// Only command-line arguments can select a local pathname. A writable registry
// must be a private, operator-owned file. Refuse pipes, links and stale writers.
struct ConfigFile {
    int fd;
    ConfigFile(const ConfigFile&)=delete;
    explicit ConfigFile(const string& path) {
#ifdef _WIN32
        fd=_wopen(utf8_path(path).c_str(),_O_RDONLY|_O_BINARY|_O_NOINHERIT);
#else
        fd=open(path.c_str(),O_RDONLY|O_CLOEXEC|O_NONBLOCK|O_NOFOLLOW);
#endif
        if(fd<0) throw Error("Cannot open the selected local file.");
    }
    ~ConfigFile() { close(fd); }
    string bytes(bool writable=false) const {
#ifdef _WIN32
        struct _stat64 info{};
        if(_fstat64(fd,&info) || (info.st_mode&_S_IFMT)!=_S_IFREG)
#else
        struct stat info{};
        if(fstat(fd,&info) || !S_ISREG(info.st_mode))
#endif
            throw Error("Select a regular local file.");
#ifdef __linux__
        if(writable && (info.st_uid!=geteuid() || info.st_nlink!=1 || (info.st_mode&077)!=0))
            throw Error("Use your own private registry file with permissions 0600.");
#else
        (void)writable;
#endif
        string raw;
        char buf[4096];
        for(;;) {
            auto count=::read(fd,buf,sizeof buf);
            if(count<0 || raw.size()+count>nac::max_file) throw Error("Unreadable file or larger than 256 KiB.");
            if(!count) break;
            raw.append(buf,count);
        }
        return raw;
    }
    Json read(bool writable=false) const {
        return Json::parse(bytes(writable),[](int depth,Json::parse_event_t,Json&){nac::require(depth<=10);return true;});
    }
};
inline Json configuration(const string& path,bool decision=false,bool writable=false) {
    try {
        Json doc=ConfigFile(path).read(writable);
        if(decision) return nac::review(doc);
        nac::validate(doc);
        return doc;
    } catch(const Json::exception&) {throw Error("Invalid NAC file.");}
}

#ifdef __linux__
inline void write_registry(const string& path,const Json& next,const Json* prior) {
    nac::validate(next);
    std::unique_ptr<ConfigFile> locked;
    if(prior) {
        locked=std::make_unique<ConfigFile>(path);
        struct stat a{},b{};
        if(flock(locked->fd,LOCK_EX|LOCK_NB) || fstat(locked->fd,&a) || lstat(path.c_str(),&b)
            || a.st_dev!=b.st_dev || a.st_ino!=b.st_ino || locked->read(true)!=*prior ||
            next.at("version")!=prior->at("version").get<unsigned>()+1)
            throw Error("Registry changed. Reopen Devices before saving.");
    }
    string tmp=path+"."+token()+".tmp";
    string data=next.dump()+"\n";
    int fd=open(tmp.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);
    if(fd<0) throw Error("Cannot create the private registry.");
    bool failed=false;
    for(size_t i=0;i<data.size();) {
        auto n=write(fd,data.data()+i,data.size()-i);
        if(n<=0) {failed=true;break;}
        i+=n;
    }
    if(fsync(fd)) failed=true;
    if(close(fd)) failed=true;
    // First creation must never replace an existing file, including a symlink.
    if(!failed) failed=prior?rename(tmp.c_str(),path.c_str())!=0:link(tmp.c_str(),path.c_str())!=0;
    if(!prior || failed) unlink(tmp.c_str());
    if(failed) throw Error("Could not save the registry. Check your file and permissions.");
}
#endif
}

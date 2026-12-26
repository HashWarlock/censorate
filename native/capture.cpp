// Single-device, non-promiscuous capture. stdout is always classic PCAP.
#include "pcap_api.hpp"
#ifdef __linux__
#include <linux/capability.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#endif
#ifdef _WIN32
#include <fcntl.h>
#else
#include <unistd.h>
#include <poll.h>
#endif
#include <charconv>
#include <chrono>
#include <cstdio>
#include <cerrno>
#include <csignal>

using namespace app;
using Clock=std::chrono::steady_clock;
static volatile std::sig_atomic_t stopping=0;
static void stop(int) {stopping=1;}
#ifdef __APPLE__
static const auto owner=getppid();
#endif

static void drop_privileges() {
#ifdef __linux__
    __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3,0};
    __user_cap_data_struct empty[2]{};
    if (syscall(SYS_capset,&header,empty) || prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0))
        throw std::runtime_error("Cannot relinquish capture privileges.");
#endif
}

// All packaged targets are little endian. Serialize records ourselves so a
// Windows CRT FILE pointer never crosses a DLL boundary.
static long long delivered=0;
static void packet(u_char*,const pcap_pkthdr* h,const u_char* data) {
    uint32_t record[]{uint32_t(h->ts.tv_sec),uint32_t(h->ts.tv_usec),h->caplen,h->len};
    if (std::fwrite(record,1,sizeof record,stdout)==sizeof record &&
        std::fwrite(data,1,h->caplen,stdout)==h->caplen) ++delivered;
}

struct Counter {
    unsigned last=0;
    long long total=0;
    long long read(unsigned value) {
        total+=uint32_t(value-last);
        last=value;
        return total;
    }
};

struct Reporter {
    bool enabled;
    Clock::time_point due{};
    Counter received{},drops{},adapter{};
    void sample(CaptureApi& api,pcap_t* source,bool final=false) {
        if (!enabled || (!final && Clock::now()<due)) return;
        due=Clock::now()+std::chrono::milliseconds(500);
        long long r=-1,d=-1,a=-1;
        pcap_stat stats{};
        if (api.stats(source,&stats)==0) {
            r=received.read(stats.ps_recv);
            d=drops.read(stats.ps_drop);
            // Many drivers return zero when interface drops are unsupported.
            if (stats.ps_ifdrop || adapter.total) a=adapter.read(stats.ps_ifdrop);
        }
#ifdef CENSORATE_CAPTURE_TEST
        // Never part of a shipped helper. Exercise nonzero loss without a NIC.
        if (std::getenv("CENSORATE_FIXTURE_STATS")) {r=55; d=7; a=2;}
#endif
        std::fprintf(stderr,"CENSORATE_STATS %lld %lld %lld %lld\n",delivered,r,d,a);
        std::fflush(stderr);
    }
};

static int run(const string& name,string_view scope,string_view port_text,bool stats) {
    unsigned port=0;
    auto parsed=std::from_chars(port_text.begin(),port_text.end(),port);
    if (parsed.ec!=std::errc{} || parsed.ptr!=port_text.end() || port>65535)
        throw std::runtime_error("Invalid viewer port.");
    const string expression=filter(scope,port);
    if (!devices().contains(name)) throw std::runtime_error("Choose a listed local interface.");
    if (isatty(fileno(stdout))) throw std::runtime_error("Redirect PCAP output to a file or pipe.");
    CaptureApi api;
    char error[PCAP_ERRBUF_SIZE]{};
    using Handle=std::unique_ptr<pcap_t,void(*)(pcap_t*)>;
#ifdef CENSORATE_CAPTURE_TEST
    drop_privileges();
    Handle source(pcap_open_offline("lab.pcap",error),api.close);
    if (!source) throw std::runtime_error(error);
#else
    Handle source(api.create(name.c_str(),error),api.close);
    if (!source) throw std::runtime_error(error);
    if (api.set_snaplen(source.get(),65535) || api.set_promisc(source.get(),0))
        throw std::runtime_error("Cannot configure capture.");
#ifdef __linux__
    // Immediate delivery can force a small fixed-slot TPACKET ring on Linux.
    // Let libpcap pack variable-size frames and retire blocks within 25 ms.
    if (pcap_set_buffer_size(source.get(),8*1024*1024) || api.set_timeout(source.get(),25))
        throw std::runtime_error("Cannot configure buffered capture.");
#else
    if (api.set_timeout(source.get(),50) || api.set_immediate_mode(source.get(),1))
        throw std::runtime_error("Cannot configure capture latency.");
#endif
    int activated=api.activate(source.get());
    drop_privileges();
    if (activated<0) {
        std::fprintf(stderr,"Censorate capture: %s\n",api.geterr(source.get()));
        return activated==PCAP_ERROR_PERM_DENIED?3:1;
    }
    if (api.setnonblock(source.get(),1,error)<0) throw std::runtime_error(error);
#endif
    if (!expression.empty()) {
        bpf_program program{};
        if (api.compile(source.get(),&program,expression.c_str(),1,PCAP_NETMASK_UNKNOWN)!=0)
            throw std::runtime_error(api.geterr(source.get()));
        int rc=api.setfilter(source.get(),&program);
        api.freecode(&program);
        if (rc) throw std::runtime_error(api.geterr(source.get()));
    }
    int type=api.datalink(source.get());
    uint32_t link=type==DLT_RAW?101:type==DLT_LOOP?108:type;
    if (link!=0 && link!=1 && link!=101 && link!=108 && link!=113 &&
        link!=228 && link!=229 && link!=276) throw std::runtime_error("Unsupported adapter link type.");
    uint32_t header[]{0xa1b2c3d4,0x00040002,0,0,65535,link};
    if (std::fwrite(header,1,sizeof header,stdout)!=sizeof header || std::fflush(stdout))
        throw std::runtime_error("Cannot open PCAP output.");
#ifndef CENSORATE_CAPTURE_TEST
    std::signal(SIGTERM,stop);
    std::signal(SIGINT,stop);
    bool buffered=false;
#ifdef _WIN32
    auto ready=api.getevent(source.get());
    if (!ready || ready==INVALID_HANDLE_VALUE) throw std::runtime_error("Cannot monitor Npcap.");
#else
    int fd=api.get_selectable_fd(source.get());
    if (fd<0) throw std::runtime_error("This adapter does not support selectable capture.");
    pollfd fds[]={{fd,POLLIN,0},{STDOUT_FILENO,0,0}};
#endif
#endif
    Reporter reporter{stats};
    while (!stopping) {
#ifdef __APPLE__
        if (getppid()!=owner) break;
#endif
        reporter.sample(api,source.get());
#ifdef CENSORATE_CAPTURE_TEST
        constexpr int batch=1;
#else
        constexpr int batch=128;
#ifdef _WIN32
        DWORD available=0;
        if (stats && !PeekNamedPipe(GetStdHandle(STD_INPUT_HANDLE),nullptr,0,nullptr,&available,nullptr)) break;
        if (!buffered) {
            auto result=WaitForSingleObject(ready,250);
            if (result==WAIT_TIMEOUT) continue;
            if (result!=WAIT_OBJECT_0) throw std::runtime_error("Adapter disconnected.");
        }
#else
        int rc=poll(fds,2,buffered?0:250);
        if (rc<0) {
            if (errno==EINTR) continue;
            throw std::runtime_error("Capture poll failed.");
        }
        if (fds[1].revents) break;
        if (fds[0].revents & (POLLERR|POLLHUP|POLLNVAL)) throw std::runtime_error("Interface disconnected.");
        if (!rc && !buffered) continue;
#endif
#endif
        int n=api.dispatch(source.get(),batch,packet,nullptr);
        if (n<0) throw std::runtime_error(api.geterr(source.get()));
        if (std::fflush(stdout) || std::ferror(stdout)) return 1;
#ifndef CENSORATE_CAPTURE_TEST
        // A full dispatch may leave records inside libpcap even after the
        // readiness event has cleared. Drain before waiting on the device.
        buffered=n==batch;
#else
        if (n && delivered%16==0) reporter.sample(api,source.get(),true);
        if (!n) {
            if (std::getenv("CENSORATE_FIXTURE_IDLE")) {
                std::signal(SIGTERM,stop);
                while (!stopping) poll(nullptr,0,50);
            }
            break;
        }
#endif
    }
    reporter.sample(api,source.get(),true);
    return 0;
}

int main(int argc,char** argv) {
    try {
        if (argc!=4 && !(argc==5 && string_view(argv[4])=="--stats"))
            throw std::runtime_error("Use censorate capture --live DEVICE.");
#ifdef _WIN32
        _setmode(_fileno(stdout),_O_BINARY);
#else
        if (geteuid()==0 || geteuid()!=getuid()) throw std::runtime_error("Use an ordinary account.");
#endif
#ifdef __linux__
        auto parent=getppid();
        std::signal(SIGTERM,SIG_DFL);
        if (prctl(PR_SET_PDEATHSIG,SIGTERM) || getppid()!=parent)
            throw std::runtime_error("Cannot monitor capture owner.");
#endif
        return run(argv[1],argv[2],argv[3],argc==5);
    } catch (const std::exception& e) {
        std::fprintf(stderr,"Censorate capture: %s\n",e.what());
        return 1;
    }
}

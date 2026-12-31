#include "host.hpp"
#include <atomic>
#include <chrono>
#ifdef __linux__
#include <sys/resource.h>
#include "doctor.hpp"
#endif
#include <charconv>
#include <iostream>
#ifdef _WIN32
#include <shellapi.h>
#endif

using namespace app;
static constexpr char usage[] =
    "Censorate 0.15.4\n"
    "  censorate controllers segmentation DIR       Verify a service lab report and capture\n"
    "  censorate mcp --segmentation DIR             Review applications, controller and packets\n"
    "  censorate controllers recovery FILE          Review a lab recovery journal offline\n"
    "  censorate mcp --recovery FILE                Read-only lab recovery review\n"
    "  censorate controllers list                   Show packaged controller examples\n"
    "  censorate controllers inspect PROFILE        Inspect one mapping offline\n"
    "  censorate controllers check PROFILE TARGET   Compare with independent target facts\n"
    "  censorate mcp --controller PROFILE --target TARGET   Read-only compatibility report\n"
    "  censorate ui                      Local packet viewer (default)\n"
#ifdef __linux__
    "  censorate ui --registry FILE      Keep a private local NAC inventory and policy\n"
    "  ui or mcp --registry FILE --radius FILE --issuer HEX   Read signed RADIUS sessions (Linux)\n"
    "      [--controller PROFILE --target TARGET --readback FILE --readback-issuer HEX [--watch]]\n"
    "  ui or mcp --registry FILE --inventory FILE --posture FILE --inventory-trust FILE   Compare signed inventory (Linux)\n"
    "  censorate doctor                  Check local files and permissions offline\n"
#endif
    "  censorate interfaces              List local adapters\n"
    "  censorate capture --live DEVICE [--scope FILTER] > packets.pcap\n"
    "  censorate profile --live DEVICE [--seconds 10] [--scope FILTER] [--progress]\n"
    "  censorate analyze [FILE|-]        FTLC decoder to JSON lines\n"
    "  censorate mcp [--pcap FILE | --snapshot FILE | --live DEVICE [--scope FILTER]]\n"
    "      [--keep-failures]             Track failures and related retries for PCAP or live\n"
    "      [--registry FILE]             Read-only registration and simulation rules\n"
    "      [--telemetry FILE]            Compare endpoint events with --registry and --pcap or --live\n"
#ifdef __linux__
    "      [--endpoint-trust FILE]       Require signed telemetry from one enrolled source\n"
#endif
    "  censorate mcp --admission FILE    Review an exported admission lab audit only\n"
    "  censorate mcp --decision FILE     Review a redacted simulation result only\n"
    "  censorate viewer > Censorate.html Offline viewer with the sample\n"
    "Filters: all, tcp, udp, dns, icmp. Use authorized interfaces only.\n";

#ifdef __linux__
// Netdev counters include all interface traffic, regardless of the BPF scope.
// Never treat a PCI path or a driver name as proof of physical hardware.
struct Netdev {
    fs::path dir;
    using Count=unsigned long long;
    static constexpr const char* keys[]={"rx_packets","tx_packets","rx_dropped","tx_dropped","rx_errors","tx_errors"};
    Count index=0;
    Json counters=Json::object();
    string kind="unverified",driver;

    explicit Netdev(const string& device) : dir(fs::path("/sys/class/net")/device) {
        if (!(std::ifstream(dir/"ifindex")>>index)) return;
        std::error_code ec;
        auto path=fs::canonical(dir,ec);
        auto name=fs::read_symlink(dir/"device/driver",ec);
        if (!ec) driver=name.filename().string();
        if (device=="lo") kind="loopback";
        else if (path.string().starts_with("/sys/devices/virtual/") || driver=="virtio_net" ||
                 driver=="hv_netvsc" || driver=="vmxnet3" || driver=="xen-netfront") kind="virtual";
        for (auto key:keys) {
            Count n;
            if (std::ifstream(dir/"statistics"/key)>>n) counters[key]=n;
        }
    }
    Json delta(const Netdev& end) const {
        if (!index || index!=end.index || driver!=end.driver) return nullptr;
        Json out={{"kind",kind},{"driver",driver.empty()?Json(nullptr):Json(driver)}};
        for (auto key:keys) {
            if (counters.contains(key) && end.counters.contains(key) && end.counters.at(key)>=counters.at(key))
                out[key]=end.counters.at(key).get<Count>()-counters.at(key).get<Count>();
            else out[key]=nullptr;
        }
        return out;
    }
};

// Linux reports combined CPU and the largest individual high-water mark
// for reaped children. The latter is not the pipeline's aggregate RSS.
static Json resources(int who) {
    rusage usage{};
    if (getrusage(who,&usage)) return nullptr;
    auto seconds=[](timeval t) {return t.tv_sec+t.tv_usec/1e6;};
    return {{"userSeconds",seconds(usage.ru_utime)},{"systemSeconds",seconds(usage.ru_stime)},
            {"peakRssKiB",usage.ru_maxrss}};
}
#endif

// Count completed FTLC events and captured lengths. No raw records or
// endpoint data are saved. Time includes startup and draining the pipeline.
static void profile(const string& device,const string& scope,unsigned seconds,bool progress) {
    using Clock=std::chrono::steady_clock;
#ifdef __linux__
    Netdev before(device);
#endif
    auto start=Clock::now();
    auto end=start+std::chrono::seconds(seconds);
    Child helper("censorate-capture",{device,scope,"0"});
    Child decoder("analyze",{"-"},fileno(helper.stream()));
    std::atomic<unsigned long long> frames{0};
    std::jthread timer([&](std::stop_token cancel) {
        auto next=start;
        while (!cancel.stop_requested()) {
            auto now=Clock::now();
            if (now>=end) {helper.stop();return;}
            if (progress && now>=next) {
                auto stats=helper.telemetry();
                if (!stats.at("received").is_null()) {
                    Json event={{"event",next==start?"ready":"progress"},{"captureStats",stats},
                                {"elapsed",std::chrono::duration<double>(now-start).count()},
                                {"decoded",frames.load(std::memory_order_relaxed)}};
                    std::cerr<<event.dump()<<std::endl;
                    next=now+std::chrono::seconds(30);
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
    });
    unsigned long long bytes=0;
    char line[65536];
    while (fgets(line,sizeof line,decoder.stream())) {
        bytes+=Json::parse(line).at("size").get<unsigned>();
        frames.fetch_add(1,std::memory_order_relaxed);
    }
    timer.request_stop();
    timer.join();
    int decoded=decoder.wait();
    if (decoded) helper.stop();
    int rc=helper.wait();
    if (rc==3) throw Error(permission_hint);
    if (decoded || rc) throw Error("Capture or decode failed. Check permissions and the local adapter.");
    double elapsed=std::chrono::duration<double>(Clock::now()-start).count();
    Json report={{"scope",scope},{"seconds",elapsed},{"decoded",frames.load()},{"bytes",bytes},
                 {"packetsPerSecond",frames.load()/elapsed},{"megabitsPerSecond",8.0*bytes/elapsed/1e6},
                 {"captureStats",helper.telemetry()}};
#ifdef __linux__
    report["host"]=resources(RUSAGE_SELF);
    report["children"]=resources(RUSAGE_CHILDREN);
    if (!report["captureStats"]["received"].is_null())
        report["netdev"]=before.delta(Netdev(device));
#endif
    std::cout << report.dump(2) << std::endl;
}

#ifdef _WIN32
static int relay(Child& child) {
    _setmode(_fileno(stdout),_O_BINARY);
    char bytes[65536];
    int n;
    while ((n=_read(_fileno(child.stream()),bytes,sizeof bytes))>0) {
        if (fwrite(bytes,1,n,stdout)!=size_t(n) || fflush(stdout)) return 1;
    }
    return n<0?1:child.wait();
}
#endif

int main(int argc,char** argv) {
    try {
#ifdef _WIN32
        int count=0;
        auto wide=CommandLineToArgvW(GetCommandLineW(),&count);
        if (!wide || count!=argc) throw Error("Cannot read arguments.");
        vector<string> utf;
        for (int i=0;i<argc;++i) utf.push_back(utf8(wide[i]));
        LocalFree(wide);
        for (int i=0;i<argc;++i) argv[i]=utf[i].data();
        SetConsoleOutputCP(CP_UTF8);
#else
        if (geteuid()==0 || getuid()!=geteuid()) throw Error("Use an ordinary account.");
#endif
        string mode=argc<2?"ui":argv[1];
        if (mode=="--help" || mode=="-h") {std::cout<<usage;return 0;}
#ifdef __linux__
        if (mode=="doctor" && argc==2) return doctor();
#endif
        if(mode=="controllers") return controllers(argc,argv);
        if(mode=="mcp" && argc==4 && string_view(argv[2])=="--segmentation" && *argv[3]) {
            segmentation_review(segmentation_check(argv[3]));
            return 0;
        }
        if(mode=="mcp" && argc==4 && string_view(argv[2])=="--recovery" && *argv[3]) {
            controller_review(recovery_check(argv[3]),true);
            return 0;
        }
        if(mode=="mcp" && argc==6 && string_view(argv[2])=="--controller" && *argv[3] &&
           string_view(argv[4])=="--target" && *argv[5]) {
            controller_review(controller_check(argv[3],argv[5]));
            return 0;
        }
        if(mode=="mcp" && argc==4 && string_view(argv[2])=="--admission" && *argv[3]) {
            admission_review(argv[3]);
            return 0;
        }
        if (mode=="ui" && argc<=2) ui();
#ifdef __linux__
        else if (mode=="ui") {
            string registry,radius,issuer;
            PilotOptions pilot;
            for(int i=2;i<argc;) {
                if(string_view(argv[i])=="--watch" && !pilot.watch){pilot.watch=true;++i;continue;}
                if(i+1>=argc || !*argv[i+1])throw Error(usage);
                string flag=argv[i];
                if(flag=="--registry" && registry.empty()) registry=argv[i+1];
                else if(flag=="--radius" && radius.empty()) radius=argv[i+1];
                else if(flag=="--issuer" && issuer.empty()) issuer=argv[i+1];
                else if(!pilot.option(flag,argv[i+1]) && !pilot.assets.option(flag,argv[i+1]))throw Error(usage);
                i+=2;
            }
            if(registry.empty())throw Error("Use --registry FILE for session review.");
            ui(registry,radius,issuer,pilot);
        }
#endif
        else if (mode=="viewer" && argc==2) std::cout<<viewer(false);
        else if (mode=="interfaces" && argc==2) {
            for (const auto& [name,label]:devices()) {
#ifdef _WIN32
                std::cout<<name<<"  "<<label<<'\n';
#else
                std::cout<<label<<'\n';
#endif
            }
        } else if (mode=="analyze" && argc<=3) {
#ifdef _WIN32
            bool file=argc==3 && string_view(argv[2])!="-";
            int in=file?_wopen(utf8_path(argv[2]).c_str(),_O_RDONLY|_O_BINARY|_O_NOINHERIT):0;
            if (in<0) throw Error("Cannot open input.");
            Child analyzer("analyze",{"-"},in);
            if (file) _close(in);
            return relay(analyzer);
#else
            execl((bin/"analyze").c_str(),"analyze",argc==3?argv[2]:"-",nullptr);
            throw Error("Missing FTLC analyzer. Build or reinstall Censorate.");
#endif
        } else if (mode=="capture" || mode=="mcp" || mode=="profile") {
            string live,file,scope,registry,radius,issuer,telemetry,endpointTrust;
            PilotOptions pilot;
            bool decision=false;
            bool snapshot=false,progress=false,keep=false;
            unsigned seconds=0;
            for (int i=2;i<argc;++i) {
                string flag=argv[i];
#ifdef __linux__
                if (flag=="--watch" && mode=="mcp" && !pilot.watch) {pilot.watch=true;continue;}
#endif
                if (flag=="--keep-failures" && mode=="mcp" && !keep) {keep=true;continue;}
                if (flag=="--progress" && mode=="profile" && !progress) {progress=true;continue;}
                if (++i>=argc || !*argv[i]) throw Error(usage);
                if (flag=="--live" && live.empty() && file.empty()) live=argv[i];
                else if (mode=="mcp" && flag=="--telemetry" && telemetry.empty()) telemetry=argv[i];
                else if (mode=="mcp" && flag=="--registry" && registry.empty()) registry=argv[i];
#ifdef __linux__
                else if (mode=="mcp" && flag=="--endpoint-trust" && endpointTrust.empty()) endpointTrust=argv[i];
                else if (mode=="mcp" && flag=="--radius" && radius.empty()) radius=argv[i];
                else if (mode=="mcp" && flag=="--issuer" && issuer.empty()) issuer=argv[i];
                else if (mode=="mcp" && (pilot.option(flag,argv[i]) || pilot.assets.option(flag,argv[i])))continue;
#endif
                else if (mode=="mcp" && flag=="--decision" && argc==4) {file=argv[i];decision=true;}
                else if ((flag=="--pcap" || flag=="--snapshot") && mode=="mcp" && file.empty() && live.empty()) {
                    file=argv[i];
                    snapshot=flag=="--snapshot";
                }
                else if (flag=="--scope" && scope.empty()) scope=argv[i];
                else if (flag=="--seconds" && mode=="profile" && !seconds) {
                    auto text=string_view(argv[i]);
                    auto r=std::from_chars(text.begin(),text.end(),seconds);
                    if (r.ec!=std::errc{} || r.ptr!=text.end() || !seconds || seconds>3660)
                        throw Error("Choose a duration of 1 to 3660 seconds.");
                } else throw Error(usage);
            }
            if (live.empty() && (mode!="mcp" || !scope.empty())) throw Error(usage);
            if (scope.empty()) scope="all";
            filter(scope,0);
            if (!live.empty() && !devices().contains(live)) throw Error("Use a name from censorate interfaces.");
            if (mode=="capture") {
#ifdef _WIN32
                if (_isatty(_fileno(stdout))) throw Error("Redirect PCAP output to a file or pipe.");
                Child helper("censorate-capture",{live,scope,"0"});
                return relay(helper);
#else
                execl((bin/"censorate-capture").c_str(),"censorate-capture",live.c_str(),scope.c_str(),"0",nullptr);
                throw Error("Cannot launch censorate-capture. Check the installation and permissions.");
#endif
            }
            if (mode=="profile") profile(live,scope,seconds?seconds:10,progress);
            else {
                if(pilot.assets.enabled() && (registry.empty() || snapshot || (file.empty() && live.empty())))
                    throw Error("Inventory review requires --registry and an explicit --pcap or --live source.");
                if(!endpointTrust.empty() && telemetry.empty())throw Error("Use --endpoint-trust with --telemetry.");
                if(!telemetry.empty() && (registry.empty() || snapshot || (live.empty() && file.empty())))
                    throw Error("Endpoint review requires --registry and an explicit --pcap or --live source.");
                if (file.empty()) {
#ifdef _WIN32
                    file=utf8((root/"sample/traffic.pcap").c_str());
#else
                    file=(root/"sample/traffic.pcap").string();
#endif
                }
                if (snapshot && keep) throw Error("Use --keep-failures only with PCAP or live input.");
                if(snapshot && !registry.empty()) throw Error("Snapshots have no discovery data.");
                if((!radius.empty() || !issuer.empty()) && (live.empty() || registry.empty()))
                    throw Error("RADIUS review requires --live DEVICE and --registry FILE.");
                mcp(file,live,scope,snapshot,keep,registry,decision,radius,issuer,pilot,telemetry,endpointTrust);
            }
        } else throw Error(usage);
        return 0;
    } catch (const std::exception& e) {
        std::cerr<<"Censorate: "<<e.what()<<'\n';
        return 1;
    }
}

#pragma once
#include "process.hpp"
#include <nlohmann/json.hpp>
#include <algorithm>
#include <fstream>
#include <thread>

namespace app {
using Json = nlohmann::json;
#ifdef _WIN32
inline const string permission_hint="Capture denied. Check Npcap permissions for this account.";
#elif defined(__APPLE__)
inline const string permission_hint="Capture denied. Check access to the BPF devices for this account.";
#else
inline const string permission_hint=
    "Capture denied. Check the capture group and cap_net_raw on censorate-capture. Run the viewer as your normal user.";
#endif

inline string asset(const char* name) {
    std::ifstream input(root / name, std::ios::binary);
    if (!input) throw Error(string("Missing Censorate asset: ") + name);
    return {std::istreambuf_iterator<char>(input), {}};
}

inline const Json& snapshot_schema() {
    static const Json spec=Json::parse(asset("docs/snapshot-v1.json"));
    return spec;
}

// Never mix counters with PCAP, JSONL or the agent's JSON-RPC transport.
// The helper writes four integers on a private diagnostics pipe. Negative
// values indicate counters the device could not provide.
class Child {
    std::unique_ptr<Process> process;
    using File=std::unique_ptr<FILE,void(*)(FILE*)>;
    static void release(FILE* file) { fclose(file); }
    File output{nullptr,release}, diagnostics{nullptr,release};
    std::mutex mutex;
    Json stats={{"delivered",0},{"received",nullptr},{"captureDrops",nullptr},{"interfaceDrops",nullptr}};
    std::thread monitor;

    void observe(bool capture) {
        char line[1024];
        while (fgets(line,sizeof line,diagnostics.get())) {
            long long sent, received, drops, adapter;
            if (capture && std::sscanf(line,"CENSORATE_STATS %lld %lld %lld %lld",&sent,&received,&drops,&adapter)==4) {
                auto count=[](long long n) {return n<0?Json(nullptr):Json(n);};
                std::lock_guard guard(mutex);
                stats={{"delivered",sent},{"received",count(received)},{"captureDrops",count(drops)},
                       {"interfaceDrops",count(adapter)}};
            } else std::fputs(line,stderr);
        }
    }
public:
    Child(const char* program, vector<string> args, int input=-1) {
        Pipe data, messages;
        bool capture=string_view(program)=="censorate-capture";
        if (capture) args.push_back("--stats");
        output.reset(data.reader());
        diagnostics.reset(messages.reader());
        process=std::make_unique<Process>(program,std::move(args),input,data.ends[1],messages.ends[1]);
        monitor=std::thread(&Child::observe,this,capture);
    }
    Child(const Child&)=delete;
    ~Child() { stop(); wait(); }
    FILE* stream() {return output.get();}
    Json telemetry() {std::lock_guard guard(mutex);return stats;}
    void stop() {process->stop();}
    int wait() {
        output.reset();
        int rc=process->wait();
        if (monitor.joinable()) monitor.join();
        return rc;
    }
};

struct InventoryOptions {
    string inventory,posture,trust;
    bool enabled() const {return !trust.empty() || !inventory.empty() || !posture.empty();}
    bool option(const string& flag,const string& value) {
        if(flag=="--inventory" && inventory.empty())inventory=value;
        else if(flag=="--posture" && posture.empty())posture=value;
        else if(flag=="--inventory-trust" && trust.empty())trust=value;
        else return false;
        return true;
    }
};
struct PilotOptions {
    InventoryOptions assets;
    string profile,target,readback,issuer;
    bool watch=false;
    bool enabled() const { return !readback.empty(); }
    bool option(const string& flag,const string& value) {
        if(flag=="--controller" && profile.empty())profile=value;
        else if(flag=="--target" && target.empty())target=value;
        else if(flag=="--readback" && readback.empty())readback=value;
        else if(flag=="--readback-issuer" && issuer.empty())issuer=value;
        else return false;
        return true;
    }
    void validate(const string& radius,const string& pin) const {
        if(!watch && profile.empty() && target.empty() && readback.empty() && issuer.empty())return;
        if(profile.empty() || target.empty() || readback.empty() || issuer.empty() ||
           radius.empty() || pin.empty() || issuer==pin || radius==readback)
            throw Error("Use --controller PROFILE --target TARGET --readback FILE --readback-issuer HEX with a separate signed RADIUS source and distinct issuer.");
    }
};
void ui(const string& registry={},const string& radius={},const string& issuer={},const PilotOptions& pilot={});
string viewer(bool live);
void mcp(const string& file, const string& live, const string& scope, bool snapshot, bool keep,const string& registry,bool decision,const string& radius,const string& issuer,const PilotOptions& pilot,const string& telemetry,const string& endpointTrust);
void admission_review(const string& report);
int controllers(int argc,char** argv);
Json controller_examples();
Json controller_check(const string& profile,const string& target);
Json recovery_check(const string& path);
struct Segmentation { Json report, recovery, packets; };
Segmentation segmentation_check(const string& path);
void segmentation_review(Segmentation session);
void controller_review(Json report,bool recovery=false);
string token();
}

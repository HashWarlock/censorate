#include "radius.hpp"
#include "inventory.hpp"
#include <httplib.h>
#ifdef __linux__
#include <sys/random.h>
#elif defined(_WIN32)
#include <bcrypt.h>
#endif
#include <deque>
#include <condition_variable>
#include <thread>
#include <sstream>
#include <iostream>

namespace app {
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
using httplib::Request;
using httplib::Response;

static string hex(string_view bytes) {
    static constexpr char digits[] = "0123456789abcdef";
    string out;
    out.reserve(2*bytes.size());
    for (unsigned char b : bytes) {
        out.push_back(digits[b >> 4]);
        out.push_back(digits[b & 15]);
    }
    return out;
}

string token() {
    char bytes[32];
#ifdef _WIN32
    if (BCryptGenRandom(nullptr,reinterpret_cast<PUCHAR>(bytes),sizeof bytes,BCRYPT_USE_SYSTEM_PREFERRED_RNG))
        throw Error("Cannot create local session key.");
#elif defined(__APPLE__)
    arc4random_buf(bytes,sizeof bytes);
#else
    if (getrandom(bytes, sizeof bytes, 0) != sizeof bytes) throw Error("Cannot create local session key.");
#endif
    return hex({bytes, sizeof bytes});
}

static uint32_t little32(string_view b, size_t at) {
    if (at + 4 > b.size()) throw Error("Short PCAP header.");
    uint32_t v = 0;
    for (unsigned i = 0; i < 4; i++) v |= uint32_t((unsigned char)b[at+i]) << (8*i);
    return v;
}

// Only the shipped lab fixture is serialized into the page. Operator files
// stay in the browser worker. Escape '<' even in the reviewed sample.
static string sample() {
    string pcap = asset("sample/traffic.pcap");
    std::istringstream events(asset("sample/events.jsonl"));
    auto rows = Json::array();
    size_t pos = 24;
    for (string line; std::getline(events, line);) {
        Json row = Json::parse(line);
        size_t n = little32(pcap, pos+8);
        pos += 16;
        if (pos+n > pcap.size() || row.at("id") != rows.size()+1 || row.at("size") != n)
            throw Error("Mismatched sample capture and events.");
        row["hex"] = hex(string_view(pcap).substr(pos, n));
        rows.push_back(std::move(row));
        pos += n;
    }
    if (rows.empty() || pos != pcap.size()) throw Error("Incomplete sample.");
    string data = Json{{"name","traffic.pcap"},{"rows",std::move(rows)}}.dump(-1,' ',true);
    for (auto i = data.find('<'); i != string::npos; i = data.find('<', i+6))
        data.replace(i, 1, "\\u003c");
    return data;
}

string viewer(bool live) {
    string page = asset("viewer/index.html");
    auto insert = [&](string_view marker, const string& value) {
        auto at = page.find(marker);
        if (at == string::npos) throw Error("Viewer assets are out of date.");
        page.replace(at, marker.size(), value);
    };
    if (live) {
        insert("PCAP terminal", "Local capture");
        insert("<body>","<body data-native-host>");
        insert("connect-src 'none'", "connect-src 'self'");
        insert("</style>", asset("local/capture.css") + "</style>");
        insert("</header>", "</header>\n" + asset("local/controls.html"));
        insert("</body>", "<script id=\"stream\" type=\"text/plain\">" + asset("local/stream.js")
            + "</script><script>" + asset("local/capture.js") + "</script></body>");
    }
    insert("/* CONTRACT */", snapshot_schema().dump(-1,' ',true));
    insert("/* FLOW_RULES */", Json::parse(asset("docs/flow-rules.json")).dump(-1,' ',true));
    insert("/* BUNDLE */", asset("viewer/snapshot.js") + "\n" + asset("viewer/timeline.js") + "\n" + asset("viewer/incidents.js") + "\n" + asset("viewer/failures.js") + "\n" + asset("viewer/view.js") + "\n" + asset("viewer/nac.js") + "\n" + asset("viewer/admission.js") + "\n" + asset("viewer/controllers.js"));
    insert("/* WORKER */", asset("viewer/decode.js"));
    insert("/* WASM */", httplib::detail::base64_encode(asset("viewer/analyze.wasm")));
    insert("/* NAC_WASM */", httplib::detail::base64_encode(asset("viewer/nac.wasm")));
    insert("/* QUARANTINE_LAB */", httplib::detail::base64_encode(asset("sample/quarantine.pcap")));
    insert("/* ADMISSION_LAB */", httplib::detail::base64_encode(asset("sample/admission.pcap")));
    insert("/* NAC_LAB */", httplib::detail::base64_encode(asset("sample/printer.pcap")));
    // Insert last so document contents never become a substitution marker.
    insert("/* DATA */", sample());
    string examples;
    try { examples=controller_examples().dump(-1,' ',true); }
    catch(const std::exception&) { examples="[]"; }
    for(auto i=examples.find('<');i!=string::npos;i=examples.find('<',i+6))
        examples.replace(i,1,"\\u003c");
    insert("/* CONTROLLERS */",examples);
    return page;
}

static void reply(Response& res, int status, const Json& data) {
    res.status = status;
    res.set_content(data.dump(), "application/json");
}

// libpcap writes native-endian microsecond PCAP. A slow tab loses whole
// records, never part of a packet. /next repeats the global header per batch.
class Capture {
    Child source;
    std::mutex mutex;
    std::condition_variable changed;
    std::deque<string> queue;
    size_t bytes = 0, dropped = 0;
    string header, problem;
    bool done = false, stopping = false;
    Clock::time_point heartbeat = Clock::now();
    std::thread reader;

    void read() {
        FILE* in = source.stream();
        string failure;
        try {
            header.resize(24);
            if (fread(header.data(), 1, 24, in) != 24 || little32(header, 0) != 0xa1b2c3d4)
                throw Error("Capture did not start. Check libpcap or Npcap and device permissions.");
            for (;;) {
                string record(16, 0);
                size_t got = fread(record.data(), 1, 16, in);
                if (!got && feof(in)) break;
                if (got != 16) throw Error("Incomplete record header.");
                size_t n = little32(record, 8);
                if (n > 262144 || n > little32(record, 12)) throw Error("Invalid frame length.");
                record.resize(n+16);
                if (fread(record.data()+16, 1, n, in) != n) throw Error("Short packet.");
                std::lock_guard guard(mutex);
                while (bytes + record.size() > 4*1024*1024 || queue.size() >= 8192) {
                    bytes -= queue.front().size();
                    queue.pop_front();
                    dropped++;
                }
                bytes += record.size();
                queue.push_back(std::move(record));
                changed.notify_one();
            }
        } catch (const Error& e) {
            failure = e.what();
            if (!feof(in)) source.stop();
        }
        int rc = source.wait();
        std::lock_guard guard(mutex);
        if (!stopping) {
            if (rc == 3) failure = permission_hint;
            if (rc && failure.empty()) failure = "Capture ended unexpectedly. Check the adapter.";
            problem = failure;
        }
        done = true;
        changed.notify_all();
    }

public:
    const string session = token();
    Capture(const string& name, const string& scope, int port)
        : source("censorate-capture", {name, scope, std::to_string(port)}) {
        reader = std::thread(&Capture::read, this);
    }
    ~Capture() { stop(); reader.join(); }
    void stop() {
        { std::lock_guard guard(mutex); stopping = true; }
        source.stop();
    }
    bool expired() {
        std::lock_guard guard(mutex);
        return Clock::now() - heartbeat > 20s;
    }
#ifdef __linux__
    Json review(Radius& feed,const Json& cfg,const string& device,const string& scope) {
        size_t count;
        {
            std::lock_guard guard(mutex);
            if(stopping || done)throw Error("Live capture ended.");
            count=dropped;
        }
        auto report=feed.read(cfg,device,scope,source.telemetry(),count);
        std::lock_guard guard(mutex);
        if(stopping || done || count!=dropped)throw Error("Capture changed. Refresh Devices.");
        return report;
    }
#endif
    bool finished() {
        std::lock_guard guard(mutex);
        return done && queue.empty();
    }
    void next(Response& res) {
        std::unique_lock guard(mutex);
        heartbeat = Clock::now();
        changed.wait_for(guard, 700ms, [&]{ return done || !queue.empty(); });
        if (!queue.empty()) changed.wait_for(guard, 60ms, [&]{
            return done || bytes >= 512*1024 || queue.size() >= 1024;
        });
        res.set_header("X-Censorate-Stats", source.telemetry().dump());
        res.set_header("X-Censorate-Dropped", std::to_string(dropped));
        if (queue.empty()) {
            if (!problem.empty()) reply(res, 400, {{"error",problem}});
            else res.status = done ? 204 : 202;
            return;
        }
        string data = header;
        for (size_t n = 0; !queue.empty() && n < 1024 && data.size() < 512*1024; n++) {
            data += queue.front();
            bytes -= queue.front().size();
            queue.pop_front();
        }
        res.set_content(std::move(data), "application/vnd.tcpdump.pcap");
    }
};

static bool matches(const Request& req, const string& key, const string& expected) {
    if (req.get_header_value_count(key) != 1) return false;
    const auto value = req.get_header_value(key);
    if (value.size() != expected.size()) return false;
    unsigned diff = 0;
    for (size_t i = 0; i < value.size(); i++) diff |= value[i] ^ expected[i];
    return diff == 0;
}

static volatile std::sig_atomic_t interrupted = 0;
static void interrupt(int) { interrupted = 1; }

void ui(const string& registry,const string& radius,const string& issuer,const PilotOptions& pilot) {
    Radius sessions;
    sessions.configure(radius,issuer,pilot);
    string sensor,scopeName;
    Json workspace;
#ifdef __linux__
    inventory::Review inventoryReview;
    inventoryReview.configure(pilot.assets,registry,{issuer,pilot.issuer});
    if(!registry.empty()) {
        if(inventoryReview.enabled() && !fs::exists(registry))throw Error("Select the existing registry to compare inventory.");
        if(!fs::exists(registry)) write_registry(registry,nac::empty(),nullptr);
        workspace=configuration(registry,false,true);
    }
#else
    (void)registry;
#endif
    auto page = viewer(true);
#ifdef __linux__
    if(inventoryReview.enabled()){
        const auto marker=page.find("<body data-native-host>");
        if(marker==string::npos)throw Error("Viewer assets are out of date.");
        page.insert(marker+5," data-inventory");
    }
#endif
    const auto key = token();
    std::mutex mutex;
    std::map<string, std::pair<string,string>> adapters;
    std::shared_ptr<Capture> active;
    httplib::Server server;
    server.new_task_queue = [] { return new httplib::ThreadPool(4, 4, 24); };
    server.set_read_timeout(5).set_write_timeout(5).set_payload_max_length(registry.empty()?1:nac::max_file);
    server.set_default_headers({{"Cache-Control","no-store"}, {"X-Content-Type-Options","nosniff"},
        {"Referrer-Policy","no-referrer"}, {"Content-Security-Policy","frame-ancestors 'none'"},
        {"Cross-Origin-Resource-Policy","same-origin"}});
    int port = server.bind_to_any_port("127.0.0.1");
    if (port <= 0) throw Error("Cannot open a private loopback listener.");
    const string host = "127.0.0.1:" + std::to_string(port), origin = "http://" + host;
    server.Get("/", [&](const Request& req, Response& res) {
        if (!matches(req,"Host",host) || req.target != "/") { res.status = 404; return; }
        res.set_content(page, "text/html; charset=utf-8");
    });
    auto handle = [&](const Request& req, Response& res) {
        if (!matches(req,"Host",host) || !matches(req,"Origin",origin) || !matches(req,"X-Censorate-Key",key)) {
            reply(res, 403, {{"error","Open the private link printed by Censorate."}});
            return;
        }
#ifdef __linux__
        if(req.target=="/inventory" && !req.has_header("Transfer-Encoding") && req.body.empty()){
            std::lock_guard guard(mutex);
            if(!inventoryReview.enabled()){reply(res,200,nullptr);return;}
            try {
                if(configuration(registry,false,true)!=workspace)throw Error("Registry changed. Refresh Devices.");
                reply(res,200,inventoryReview.read(workspace));
            }catch(const Error& e){reply(res,400,{{"error",e.what()}});}
            return;
        }
        if(req.path=="/inventory"){reply(res,400,{{"error","Expected an empty local request."}});return;}
        if(req.target=="/registry" && !req.has_header("Transfer-Encoding")) {
            std::lock_guard guard(mutex);
            if(registry.empty()) {reply(res,200,nullptr);return;}
            try {
                if(req.body.empty()) {
                    auto latest=configuration(registry,false,true);
                    if(workspace!=latest)sessions.forget();
                    workspace=std::move(latest);
                }
                else {
                    auto next=Json::parse(req.body,[](int depth,Json::parse_event_t,Json&){nac::require(depth<10);return true;});
                    write_registry(registry,next,&workspace);
                    sessions.forget();
                    workspace=std::move(next);
                }
                reply(res,200,workspace);
            } catch(const Json::exception&) { reply(res,400,{{"error","Invalid registry."}}); }
              catch(const Error& e) { reply(res,400,{{"error",e.what()}}); }
            return;
        }
#else
        if(req.target=="/registry") {reply(res,200,nullptr);return;}
#endif
        if (!req.body.empty() || req.has_header("Transfer-Encoding") || req.target != req.path) {
            reply(res, 400, {{"error","Expected an empty local request."}});
            return;
        }
        try {
            std::unique_lock guard(mutex);
            if (req.path == "/interfaces") {
                adapters.clear();
                auto items = Json::array();
                for (auto& [name, label] : devices()) {
                    auto id = token();
                    adapters[id] = {name,label};
                    items.push_back({{"id",id},{"label",label}});
                }
                if (items.empty()) throw Error("No local interfaces available. Open a PCAP or refresh.");
                reply(res, 200, items);
            } else if (req.path == "/start") {
                auto found = adapters.find(req.get_header_value("X-Censorate-Device"));
                if (found == adapters.end()) throw Error("Choose a listed interface. Refresh if the list changed.");
                if (active && !active->finished()) throw Error("Stop capture in the original tab first.");
                auto scope = req.get_header_value("X-Censorate-Scope");
                filter(scope, port);
                const auto& [name,label] = found->second;
                active = std::make_shared<Capture>(name, scope, port);
                sessions.resetCapture();
                sensor=name;scopeName=scope;
                reply(res, 200, {{"session",active->session},{"name",label}});
            } else if (!active || !matches(req,"X-Censorate-Session",active->session)) {
                reply(res, 409, {{"error","This capture has ended. Start a new capture."}});
            } else {
                if(req.path=="/sessions") {
#ifdef __linux__
                    if(sessions.enabled()) {
                        if(configuration(registry,false,true)!=workspace) {
                            sessions.forget();
                            throw Error("Registry changed. Refresh Devices.");
                        }
                        auto data=active->review(sessions,workspace,sensor,scopeName);
                        data["version"]=workspace.at("version");
                        reply(res,200,data);
                        return;
                    }
#endif
                    reply(res,200,nullptr);
                    return;
                }
                auto session = active;
                guard.unlock();
                if (req.path == "/stop") { session->stop(); res.status = 204; }
                else session->next(res);
            }
        } catch (const Error& e) { reply(res, 400, {{"error",e.what()}}); }
    };
#ifdef __linux__
    server.Post("/inventory",handle);
#endif
    for (auto path : {"/interfaces","/start","/next","/stop","/registry","/sessions"}) server.Post(path, handle);
    std::signal(SIGINT, interrupt);
    std::signal(SIGTERM, interrupt);
    std::jthread monitor([&](std::stop_token stop) {
#ifdef __linux__
        auto next=Clock::now();
#endif
        while (!stop.stop_requested()) {
            std::this_thread::sleep_for(200ms);
            if (interrupted && server.is_running()) { server.stop(); return; }
            std::lock_guard guard(mutex);
            if (active && active->expired()) { active->stop(); active.reset(); }
#ifdef __linux__
            if(pilot.watch && active && Clock::now()>=next) {
                next=Clock::now()+1s;
                try {
                    if(configuration(registry,false,true)==workspace)
                        active->review(sessions,workspace,sensor,scopeName);
                    else sessions.forget();
                } catch(const std::exception&) { sessions.forget(); }
            }
#endif
        }
    });
    std::cout << "Open this private link on this computer. Ctrl+C closes the viewer.\n"
              << origin << "/#" << key << std::endl;
    if (!server.listen_after_bind()) throw Error("Local listener stopped unexpectedly.");
}
}

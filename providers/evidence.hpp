#pragma once
// Producer-side v1 boundary. No scanner SDK, packet input or control API.
#include "../native/endpoint_source.hpp"
#include "../native/signer.hpp"
#include <chrono>

namespace provider {
using std::string;
inline uint64_t micros() {
    return std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

struct Scope {
    string site,source,asset;
    bool operator==(const Scope&) const = default;
};
struct ProcessRef {
    string mac,segment,process,instance;
    bool operator==(const ProcessRef&) const = default;
};
struct Connection {
    string id;
    uint64_t us{};
    ProcessRef owner;
    string transport,local,remote; // v1 requires observed outbound IPv4 TCP.
};
enum class Verdict {unknown, malicious, suspicious, benign};
struct Detection {
    string id;
    uint64_t us{};
    ProcessRef owner;
    Verdict verdict{};
    string engine,rule,imageSha256,policySha256;
};
struct Observation {
    Scope scope;
    Connection connection;
    Detection detection;
};

class Publisher {
    app::Signer signer;
    const app::Json pin;
    const Scope enrolled;
    uint64_t lastSequence=0,lastIssued=0;

    static const char* verdictName(Verdict verdict) {
        switch(verdict) {
        case Verdict::malicious: return "malicious";
        case Verdict::suspicious: return "suspicious";
        case Verdict::benign: return "benign";
        default: throw app::Error("No complete endpoint verdict.");
        }
    }
public:
    Publisher(const string& key,const string& trustFile):
        signer(key),pin(nac::endpoint::trust(app::ConfigFile(trustFile).bytes())),
        enrolled{pin.at("site"),pin.at("source"),pin.at("asset")} {
        nac::require(pin.at("issuer")==signer.pin,"Key differs from enrollment.");
    }
    const Scope& scope() const {return enrolled;}
    void checkSender(const string& mac,const string& segment) const {
        nac::require(pin.at("mac")==mac && pin.at("segment")==segment,"Sender differs from enrollment.");
    }

    // Only the trusted caller supplies the request. The adapter supplies facts.
    // In-memory ordering only. Callers must manage sequence across restarts.
    string publish(const Observation& sample,uint64_t sequence,const string& challenge) {
        using namespace nac::endpoint;
        using nac::Json;
        using nac::require;
        const auto& [scope,c,d]=sample;
        require(scope==enrolled && c.owner==d.owner,"Conflicting endpoint observations.");
        const auto& [mac,segment,process,instance]=c.owner;
        checkSender(mac,segment);
        const auto issued=micros();
        timeUs(sequence);
        timeUs(issued);
        require(sequence>lastSequence && issued>=lastIssued && nac::hex64(challenge),"Invalid observation request.");
        for(auto us:{c.us,d.us})require(us<=issued && issued-us<alertUs,"Stale or future observation.");
        require(nac::hex64(d.imageSha256) && nac::hex64(d.policySha256) && nac::label(d.engine) && nac::label(d.rule),
                "Missing or invalid detection provenance.");

        // Project only the v1 allowlist. validateBatch checks labels, IDs, times
        // and canonical addresses using the same code as both reviewers.
        Json socket={{"mac",mac},{"segment",segment},{"process",process},{"instance",instance}};
        Json detection=socket;
        socket.update({{"id",c.id},{"us",c.us},{"transport",c.transport},{"local",c.local},{"remote",c.remote}});
        detection.update({{"id",d.id},{"us",d.us},{"verdict",verdictName(d.verdict)}});
        Json batch={{"schema","censorate.endpoint.v1"},{"source",scope.source},{"site",scope.site},
                    {"connections",Json::array({socket})},{"detections",Json::array({detection})}};
        validateBatch(batch);
        Json report={{"schema","censorate.endpoint-report.v1"},{"batch",std::move(batch)},{"sequence",sequence},
            {"challenge",challenge},{"issuedUs",issued},{"asset",scope.asset},{"imageSha256",d.imageSha256},
            {"engine",d.engine},{"rule",d.rule},{"policySha256",d.policySha256}};
        auto envelope=signer.sign(report.dump());
        lastSequence=sequence;
        lastIssued=issued;
        return envelope;
    }
};
}

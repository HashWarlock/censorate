#pragma once
#include "../../native/registry.hpp"
#include "../../native/digest.hpp"
#include <clamav.h>
#include <optional>

namespace provider {
class Scanner {
    std::unique_ptr<cl_engine,decltype(&cl_engine_free)> handle{nullptr,cl_engine_free};
public:
    static constexpr auto extension="ndb";
    static const char* version(){return cl_retver();}
    static std::string engine(){return std::string("ClamAV ")+version();}
    const std::string policy;

    explicit Scanner(const std::string& db):policy(app::digest(app::ConfigFile(db).bytes())) {
        nac::require(db.ends_with(".ndb") && cl_init(CL_INIT_DEFAULT)==CL_SUCCESS);
        handle.reset(cl_engine_new());
        unsigned count=0;
        nac::require(handle && cl_load(db.c_str(),handle.get(),&count,CL_DB_STDOPT)==CL_SUCCESS && count &&
            cl_engine_compile(handle.get())==CL_SUCCESS && app::digest(app::ConfigFile(db).bytes())==policy,
            "Unavailable or changed ClamAV policy.");
    }
    std::optional<std::string> match(const std::string& bytes) const {
        std::unique_ptr<cl_fmap_t,decltype(&cl_fmap_close)> map(
            cl_fmap_open_memory(bytes.data(),bytes.size()),cl_fmap_close);
        nac::require(bool(map));
        const char* signature=nullptr;
        cl_scan_options options{};
        auto rc=cl_scanmap_callback(map.get(),nullptr,&signature,nullptr,handle.get(),&options,nullptr);
        if(rc==CL_CLEAN)return std::nullopt;
        nac::require(rc==CL_VIRUS && signature,"ClamAV scan failed.");
        return signature;
    }
};
}

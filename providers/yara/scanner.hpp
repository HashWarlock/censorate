#pragma once
#include "../../native/registry.hpp"
#include "../../native/digest.hpp"
#include <yara.h>
#include <cstring>
#include <optional>

namespace provider {
class Scanner {
    struct Library {
        Library(){nac::require(yr_initialize()==ERROR_SUCCESS,"Cannot initialize YARA.");}
        ~Library(){yr_finalize();}
        Library(const Library&)=delete;
    } library;
    std::unique_ptr<YR_RULES,decltype(&yr_rules_destroy)> rules{nullptr,yr_rules_destroy};

    struct Result {
        const char* first=nullptr;
        unsigned evaluated=0;
        bool finished=false;
    };
    // Never throw across the C callback. Report a deterministic label if
    // multiple rules match the same image. V1 has only one rule field.
    static int record(YR_SCAN_CONTEXT*,int message,void* data,void* user) noexcept {
        auto& result=*static_cast<Result*>(user);
        switch(message) {
        case CALLBACK_MSG_RULE_MATCHING: {
            const char* id=static_cast<YR_RULE*>(data)->identifier;
            if(!result.first || std::strcmp(id,result.first)<0)result.first=id;
            ++result.evaluated;
            break;
        }
        case CALLBACK_MSG_RULE_NOT_MATCHING: ++result.evaluated;break;
        case CALLBACK_MSG_SCAN_FINISHED: result.finished=true;break;
        default: return CALLBACK_ERROR; // Includes modules, warnings and partial scans.
        }
        return CALLBACK_CONTINUE;
    }
public:
    static constexpr auto extension="yar";
    static const char* version(){return YR_VERSION;}
    static std::string engine(){return std::string("YARA ")+version();}
    std::string policy;

    explicit Scanner(const std::string& path) {
        nac::require(path.ends_with(".yar") || path.ends_with(".yara"));
        const auto source=app::ConfigFile(path).bytes();
        nac::require(!source.empty() && source.find('\0')==std::string::npos);
        policy=app::digest(source);
        YR_COMPILER* raw=nullptr;
        nac::require(yr_compiler_create(&raw)==ERROR_SUCCESS);
        std::unique_ptr<YR_COMPILER,decltype(&yr_compiler_destroy)> compiler(raw,yr_compiler_destroy);
        // Only the exact bytes covered by policySha256 may supply rules.
        yr_compiler_set_include_callback(raw,nullptr,nullptr,nullptr);
        nac::require(yr_compiler_add_string(raw,source.c_str(),nullptr)==0,"Invalid YARA policy.");
        YR_RULES* compiled=nullptr;
        nac::require(yr_compiler_get_rules(raw,&compiled)==ERROR_SUCCESS);
        rules.reset(compiled);
        nac::require(compiled->num_rules>0 && compiled->num_rules<=256);
        YR_RULE* rule=nullptr;
        yr_rules_foreach(compiled,rule) {
            nac::require(!RULE_IS_PRIVATE(rule) && !RULE_IS_GLOBAL(rule) &&
                         nac::label(rule->identifier),"Expected public YARA rules with short identifiers.");
        }
    }
    std::optional<std::string> match(const std::string& bytes) const {
        Result result;
        const auto flags=SCAN_FLAGS_REPORT_RULES_MATCHING|SCAN_FLAGS_REPORT_RULES_NOT_MATCHING;
        int rc=yr_rules_scan_mem(rules.get(),reinterpret_cast<const uint8_t*>(bytes.data()),
                                 bytes.size(),flags,record,&result,2);
        nac::require(rc==ERROR_SUCCESS && result.finished && result.evaluated==rules->num_rules,
                     "Incomplete YARA scan.");
        if(!result.first)return std::nullopt;
        return result.first;
    }
};
}

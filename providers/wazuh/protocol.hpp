#pragma once
// Strict profile for the Wazuh secure-agent JSON pipeline.
#include "../evidence.hpp"
#include "../../native/digest.hpp"

namespace provider::wazuh {
using namespace app;
using namespace nac::endpoint;
inline constexpr auto version="4.14.12";
inline void checkVersion() {
    auto info=parse(ConfigFile("/var/ossec/VERSION.json").bytes());
    require(info.at("version")==version && info.at("commit")=="885499b");
}
inline Json event(const Json& witness,const string& envelope) {
    return {{"kind","censorate-image-v1"},{"image_sha256",witness.at("imageSha256")},
        {"instance",witness.at("instance")},{"observed_us",std::to_string(timeUs(witness.at("us")))},
        {"witness_sha256",digest(envelope)}};
}
}

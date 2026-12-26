#pragma once
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>

namespace app {
using std::string;
using std::string_view;

// Only ordinary interfaces in this network namespace. No filenames, libpcap
// pseudo-devices, remote capture URLs, arbitrary filters or "any" device.
inline std::map<string, string> devices() {
    ifaddrs* first = nullptr;
    if (getifaddrs(&first)) throw std::runtime_error("Cannot list local interfaces.");
    std::unique_ptr<ifaddrs, decltype(&freeifaddrs)> list(first, freeifaddrs);
    std::map<string, string> names;
    for (auto* it = first; it; it = it->ifa_next) {
        string name = it->ifa_name;
        if (!it->ifa_addr || name == "any" || name.starts_with("usbmon") ||
            name.starts_with("bluetooth") || name == "nflog" || name == "nfqueue" ||
            name.starts_with("dbus-") || name.find_first_not_of(
                "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") != string::npos) continue;
        if (it->ifa_addr->sa_family == AF_PACKET) names.try_emplace(name, name);
        if (it->ifa_addr->sa_family == AF_INET) {
            char addr[INET_ADDRSTRLEN];
            auto* ip = reinterpret_cast<sockaddr_in*>(it->ifa_addr);
            if (inet_ntop(AF_INET, &ip->sin_addr, addr, sizeof addr)) names[name] = name + "  ·  " + addr;
        }
    }
    return names;
}

inline string filter(string_view scope, unsigned port) {
    string expression;
    if (scope == "tcp" || scope == "udp") expression = scope;
    else if (scope == "dns") expression = "port 53";
    else if (scope == "icmp") expression = "(icmp or icmp6)";
    else if (scope != "all") throw std::runtime_error("Use all, tcp, udp, dns or icmp.");
    if (port) {
        if (!expression.empty()) expression += " and ";
        expression += "not (host 127.0.0.1 and tcp port " + std::to_string(port) + ")";
    }
    return expression;
}
}

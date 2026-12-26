#pragma once
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <vector>
#else
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#ifdef __APPLE__
#include <net/if_dl.h>
#endif
#endif
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>

namespace app {
using std::string;
using std::string_view;

#ifdef _WIN32
inline string utf8(const wchar_t* wide) {
    int n=WideCharToMultiByte(CP_UTF8,0,wide,-1,nullptr,0,nullptr,nullptr);
    if (!n) return {};
    string out(n,0);
    WideCharToMultiByte(CP_UTF8,0,wide,-1,out.data(),n,nullptr,nullptr);
    out.pop_back();
    return out;
}

// Use only adapter GUIDs reported by Windows, plus Npcap's loopback device.
// Display labels never become executable arguments.
inline std::map<string,string> devices() {
    ULONG length=16384;
    std::vector<unsigned char> storage;
    IP_ADAPTER_ADDRESSES* first=nullptr;
    ULONG result=ERROR_BUFFER_OVERFLOW;
    for (int i=0; i<3 && result==ERROR_BUFFER_OVERFLOW; ++i) {
        storage.resize(length);
        first=reinterpret_cast<IP_ADAPTER_ADDRESSES*>(storage.data());
        result=GetAdaptersAddresses(AF_UNSPEC,0,nullptr,first,&length);
    }
    if (result!=NO_ERROR) throw std::runtime_error("Cannot list Windows interfaces.");
    std::map<string,string> names;
    names["\\Device\\NPF_Loopback"]="Npcap loopback";
    for (auto* a=first; a; a=a->Next) {
        if (a->IfType==IF_TYPE_SOFTWARE_LOOPBACK || !a->AdapterName) continue;
        string id=a->AdapterName;
        if (id.size()!=38 || id.front()!='{' || id.back()!='}' ||
            id.find_first_not_of("abcdefABCDEF0123456789{}-")!=string::npos) continue;
        names["\\Device\\NPF_"+id]=a->FriendlyName?utf8(a->FriendlyName):id;
    }
    return names;
}
#else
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
#ifdef __APPLE__
        if (it->ifa_addr->sa_family == AF_LINK) names.try_emplace(name, name);
#else
        if (it->ifa_addr->sa_family == AF_PACKET) names.try_emplace(name, name);
#endif
        if (it->ifa_addr->sa_family == AF_INET) {
            char addr[INET_ADDRSTRLEN];
            auto* ip = reinterpret_cast<sockaddr_in*>(it->ifa_addr);
            if (inet_ntop(AF_INET, &ip->sin_addr, addr, sizeof addr)) names[name] = name + "  ·  " + addr;
        }
    }
    return names;
}

#endif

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

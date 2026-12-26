#pragma once
#include "device.hpp"
#include <pcap/pcap.h>
#ifdef __APPLE__
#include <dlfcn.h>
#endif

// Linux links the distribution library. On macOS and Windows resolve only the
// OS libpcap or separately installed Npcap, never a DLL in a writable cwd.
struct CaptureApi {
#ifdef _WIN32
    static HMODULE library() {
        wchar_t system[MAX_PATH];
        auto size=GetSystemDirectoryW(system,MAX_PATH);
        if (!size || size>=MAX_PATH) return nullptr;
        auto path=std::wstring(system)+L"\\Npcap\\wpcap.dll";
        return LoadLibraryExW(path.c_str(),nullptr,LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
    HMODULE module=library();
    auto symbol(const char* name) -> FARPROC {
        auto address=module?GetProcAddress(module,name):nullptr;
        if (!address) throw std::runtime_error("Install a current x64 version of Npcap.");
        return address;
    }
#elif defined(__APPLE__)
    void* module=dlopen("/usr/lib/libpcap.A.dylib",RTLD_LOCAL|RTLD_NOW);
    void* symbol(const char* name) {
        void* address=module?dlsym(module,name):nullptr;
        if (!address) throw std::runtime_error("Cannot load system libpcap.");
        return address;
    }
#endif
#if defined(_WIN32) || defined(__APPLE__)
#define CAPTURE_API(name) decltype(&::pcap_##name) name=reinterpret_cast<decltype(&::pcap_##name)>(symbol("pcap_" #name))
#else
#define CAPTURE_API(name) static constexpr auto name=&::pcap_##name
#endif
    CAPTURE_API(create);
    CAPTURE_API(close);
    CAPTURE_API(set_snaplen);
    CAPTURE_API(set_promisc);
    CAPTURE_API(set_timeout);
    CAPTURE_API(set_immediate_mode);
    CAPTURE_API(activate);
    CAPTURE_API(setnonblock);
    CAPTURE_API(compile);
    CAPTURE_API(setfilter);
    CAPTURE_API(freecode);
    CAPTURE_API(geterr);
    CAPTURE_API(datalink);
    CAPTURE_API(dispatch);
    CAPTURE_API(stats);
#ifdef _WIN32
    CAPTURE_API(getevent);
#else
    CAPTURE_API(get_selectable_fd);
#endif
#undef CAPTURE_API
};

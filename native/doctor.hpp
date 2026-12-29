#pragma once
// Linux preflight only. Never load the capture library or open a device.
#include "host.hpp"
#include <iostream>
#include <linux/capability.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/xattr.h>

namespace app {
inline int doctor() {
    vector<string> offline,live;
    auto helper=bin/"censorate-capture";
    auto issue=[&](const fs::path& path,const string& text) {
        (path==helper?live:offline).push_back(path.filename().string()+": "+text);
    };
    for (auto path:{bin/"censorate",bin/"analyze",helper}) {
        struct stat st{};
        if (lstat(path.c_str(),&st)!=0 || !S_ISREG(st.st_mode)) {
            issue(path,"missing or not a regular file");
            continue;
        }
        if (access(path.c_str(),X_OK)) issue(path,"execute access denied, check group membership");
        if (st.st_mode&(S_ISUID|S_ISGID)) issue(path,"remove setuid/setgid");
        vfs_ns_cap_data caps{};
        auto n=getxattr(path.c_str(),"security.capability",&caps,sizeof caps);
        if (n<0 && errno!=ENODATA) {
            issue(path,"could not verify file capabilities");
            continue;
        }
        if (path!=helper) {
            if (n>=0) issue(path,"remove file capabilities");
            continue;
        }
        if (n<0) {
            issue(path,"capture disabled, cap_net_raw=ep is absent");
            continue;
        }
        // x86-64 VFS capabilities use little-endian words.
        if ((n!=XATTR_CAPS_SZ_2 && n!=XATTR_CAPS_SZ_3) ||
            !(caps.magic_etc & VFS_CAP_FLAGS_EFFECTIVE) ||
            caps.data[0].permitted!=(1u<<CAP_NET_RAW) || caps.data[1].permitted ||
            caps.data[0].inheritable || caps.data[1].inheritable || caps.rootid)
            issue(path,"expected only cap_net_raw=ep");
        if (st.st_uid || (st.st_mode&0777)!=0750) issue(path,"require root ownership and restricted group access (0750)");
        for (auto dir=bin;;dir=dir.parent_path()) {
            struct stat parent{};
            if (stat(dir.c_str(),&parent) || parent.st_uid || (parent.st_mode&0022)) {
                issue(path,"check ownership and write access on parent directories");
                break;
            }
            if (dir==dir.root_path()) break;
        }
        struct statvfs mount{};
        if (statvfs(path.c_str(),&mount) || (mount.f_flag & ST_NOSUID))
            issue(path,"file capabilities may be suppressed on this mount");
        if (prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=0 || prctl(PR_CAPBSET_READ,CAP_NET_RAW,0,0,0)!=1)
            issue(path,"process policy blocks capture privileges");
    }
    for (auto file:{"local/controls.html","local/capture.css","local/capture.js","local/stream.js",
                    "viewer/index.html","viewer/nac.wasm","viewer/nac.js","viewer/admission.js","viewer/controllers.js","sample/admission.pcap","sample/printer.pcap","sample/quarantine.pcap","viewer/view.js","viewer/decode.js","viewer/analyze.wasm",
                    "viewer/snapshot.js","viewer/timeline.js","viewer/incidents.js","viewer/failures.js",
                    "docs/flow-rules.json","docs/snapshot-v1.json","docs/mcp-tools.json","sample/traffic.pcap","sample/events.jsonl"}) {
        if (access((root/file).c_str(),R_OK)) offline.push_back(string("Cannot read ")+file);
    }
    try { controller_examples(); }
    catch(const std::exception&) { offline.push_back("Missing or incompatible controller profile examples."); }
    Json report={{"offlineChecksPassed",offline.empty()},{"captureChecksPassed",live.empty() && offline.empty()},
                 {"offlineIssues",offline},{"captureIssues",live},
                 {"scope","Static file and permission checks only. Verify libpcap and the authorized adapter with profile."}};
    std::cout<<report.dump(2)<<std::endl;
    return !offline.empty()?1:!live.empty()?2:0;
}
}

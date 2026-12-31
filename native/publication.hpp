#pragma once
// Shared by the standalone reference and authenticated publishers only.
// The caller establishes the provenance of both snapshots before joining.
#include "signed_feed.hpp"
#include "signer.hpp"

namespace app::publication {
using nac::require;
using nac::shape;
using nac::label;
inline Json snapshot(Json doc,const string& schema,uint64_t now) {
    if(schema=="censorate.switch.v1")
        shape(doc,{"schema","site","interface","NAS-Identifier","issued","sequence","sessions","target"});
    else shape(doc,{"schema","site","interface","NAS-Identifier","issued","sequence","sessions"});
    require(doc.at("schema")==schema && label(doc.at("site")) && label(doc.at("NAS-Identifier")) &&
            label(doc.at("interface")) && doc.at("sessions").is_array() && doc.at("sessions").size()<=128);
    SignedFeed::num(doc.at("sequence"),9007199254740991ull);
    auto issued=SignedFeed::num(doc.at("issued"));
    require(issued<=now && now-issued<30,"Refresh the input snapshot. Check source clocks.");
    return doc;
}

// Two complete projections of one AAA collection, with a common collection
// number. Accounting cannot assert certificate validity, posture or identity.
inline Json radius(const Json& auth,Json doc) {
    for(auto k:{"site","interface","NAS-Identifier","sequence","issued"})
        require(auth.at(k)==doc.at(k),"Authentication and accounting collections differ.");
    const uint64_t issued=doc.at("issued");
    std::map<string,const Json*> claims;
    for(const auto& s:auth.at("sessions")) {
        shape(s,{"id","port","mac","segment","start","status","fingerprint","managed","expires"});
        require(label(s.at("id")) && label(s.at("port")) && nac::mac(s.at("mac")) &&
                SignedFeed::segment(s.at("segment")) && SignedFeed::num(s.at("start"))<=issued &&
                SignedFeed::num(s.at("expires"))>s.at("start") && s.at("managed").is_boolean());
        const auto& status=s.at("status");
        require(status=="verified" || status=="revoked" || status=="unknown");
        if(status=="verified") require(nac::hex64(s.at("fingerprint")));
        else require(s.at("fingerprint").is_null() && s.at("managed")==false);
        require(claims.emplace(s.at("id"),&s).second,"Duplicate authentication session.");
    }
    std::set<string> ids;
    for(auto& s:doc.at("sessions")) {
        shape(s,{"Acct-Session-Id","NAS-Port-Id","Calling-Station-Id","Tunnel-Private-Group-Id",
                 "Start-Time","Event-Timestamp","Acct-Status-Type","Filter-Id","Expires-At"});
        const string id=s.at("Acct-Session-Id");
        require(ids.insert(id).second,"Duplicate accounting session.");
        SignedFeed::num(s.at("Expires-At"));
        const Json* claim=claims.contains(id)?claims.at(id):nullptr;
        const bool joined=claim && claim->at("port")==s.at("NAS-Port-Id") &&
            claim->at("mac")==s.at("Calling-Station-Id") && claim->at("segment")==s.at("Tunnel-Private-Group-Id") &&
            claim->at("start")==s.at("Start-Time");
        s["Auth-Status"]=joined?claim->at("status"):Json("unknown");
        const bool verified=s.at("Auth-Status")=="verified";
        s["EAP-Type"]=verified?"TLS":"Unknown";
        s["Cert-Verified"]=verified;
        s["Cert-SHA256"]=verified?claim->at("fingerprint"):Json(nullptr);
        s["Managed"]=verified && claim->at("managed")==true;
        if(joined && claim->at("expires")<s.at("Expires-At"))s["Expires-At"]=claim->at("expires");
        validateRadiusRow(s,issued,true);
    }
    doc["schema"]="censorate.radius.v2";
    return doc;
}
// Serialize cooperating writers on the directory. Never overwrite a file
// outside the same issuer, source and stream. Preserve the source timestamp.
// A stricter producer may reconcile the next collection with the last
// signed publication while holding the same lock as the atomic replacement.
using Transition=void (*)(const Json&,Json&);
inline bool publish(const fs::path& path,const Signer& signer,Json doc,Transition transition=nullptr) {
    auto dir=path.has_parent_path()?path.parent_path():fs::path(".");
    string name=path.filename();
    require(!name.empty() && name!="." && name!="..");
    ConfigFile lock(dir);
    struct stat info{};
    require(!fstat(lock.fd,&info) && S_ISDIR(info.st_mode) && info.st_uid==geteuid() &&
            !(info.st_mode&077) && !flock(lock.fd,LOCK_EX|LOCK_NB),"Use an owned, private output directory.");
    bool exists=fstatat(lock.fd,name.c_str(),&info,AT_SYMLINK_NOFOLLOW)==0;
    require(exists || errno==ENOENT);
    Json prior;
    if(exists) {
        SignedFeed validator;
        validator.configure(path,signer.pin);
        prior=validator.previousDocument(ConfigFile(path).bytes(true));
        const auto same=[&](const char* k){return prior.at(k)==doc.at(k);};
        require(same("schema") && same("site"),"Use a separate output for each issuer and site.");
        if(doc.at("schema")=="censorate.inventory.v1" || doc.at("schema")=="censorate.posture.v1")
            require(same("source"),"Use a separate output for each inventory source.");
        else require(same("interface") && same("NAS-Identifier"),"Use a separate output for each switch.");
        if(!transition && prior==doc)return false;
        require(prior.at("sequence")<doc.at("sequence") && prior.at("issued")<=doc.at("issued"),
                "The collection is older or its sequence was reused.");
    }
    if(transition)transition(prior,doc);
    string bytes=signer.sign(doc.dump());
    // Do not use the destination itself as the staging file.
    string tmp=".publish-"+std::to_string(getpid());
    require(tmp!=name);
    int fd=openat(lock.fd,tmp.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);
    require(fd>=0,"Cannot create private temporary file.");
    bool ok=true;
    for(size_t i=0;i<bytes.size();) {
        auto n=write(fd,bytes.data()+i,bytes.size()-i);
        if(n<=0){ok=false;break;}
        i+=n;
    }
    if(fsync(fd))ok=false;
    if(close(fd))ok=false;
    if(ok)ok=!renameat2(lock.fd,tmp.c_str(),lock.fd,name.c_str(),exists?0:RENAME_NOREPLACE);
    if(!ok)unlinkat(lock.fd,tmp.c_str(),0);
    require(ok && !fsync(lock.fd),"Cannot complete private file publication.");
    return true;
}
} // namespace app::publication

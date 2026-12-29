// Standalone Linux reference publisher. Deploy each mode at its own trusted
// source. The viewer, capture helper and MCP never load or invoke this binary.
#include "signed_feed.hpp"
#include "digest.hpp"
#include "../controller/profile.hpp"
#include <openssl/pem.h>
#include <sys/resource.h>
#include <iostream>

namespace {
using namespace app;
using nac::require;
using nac::shape;
using nac::label;
constexpr auto usage=
    "censorate-export pin KEY.pem\n"
    "censorate-export radius KEY.pem AUTH ACCOUNTING OUTPUT [--watch]\n"
    "censorate-export readback KEY.pem SWITCH TARGET OUTPUT [--watch]\n";

string hex(const unsigned char* bytes,size_t size) {
    string text;
    for(size_t i=0;i<size;++i) {
        text+="0123456789abcdef"[bytes[i]>>4];
        text+="0123456789abcdef"[bytes[i]&15];
    }
    return text;
}
struct Signer {
    std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> key{nullptr,EVP_PKEY_free};
    string pin;
    explicit Signer(const string& file) {
        auto pem=ConfigFile(file).bytes(true);
        std::unique_ptr<BIO,decltype(&BIO_free)> input(BIO_new_mem_buf(pem.data(),int(pem.size())),BIO_free);
        require(bool(input));
        key.reset(PEM_read_bio_PrivateKey(input.get(),nullptr,[](char*,int,int,void*){return 0;},nullptr));
        OPENSSL_cleanse(pem.data(),pem.size());
        require(key && EVP_PKEY_is_a(key.get(),"ED25519"),"Expected a private Ed25519 PEM.");
        unsigned char data[32];
        size_t size=sizeof data;
        require(EVP_PKEY_get_raw_public_key(key.get(),data,&size)==1 && size==sizeof data);
        pin=hex(data,size);
    }
    string sign(const string& body) const {
        unsigned char sig[64];
        size_t size=sizeof sig;
        std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
        require(ctx && EVP_DigestSignInit(ctx.get(),nullptr,nullptr,nullptr,key.get())==1);
        require(EVP_DigestSign(ctx.get(),sig,&size,reinterpret_cast<const unsigned char*>(body.data()),body.size())==1
                && size==sizeof sig && body.size()+129<=nac::max_file);
        return hex(sig,size)+"\n"+body;
    }
};

Json input(const string& file,const string& schema,uint64_t now) {
    auto doc=SignedFeed::parse(ConfigFile(file).bytes(true));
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
Json radius(const string& authFile,const string& accountingFile,uint64_t now) {
    auto auth=input(authFile,"censorate.auth.v1",now);
    auto doc=input(accountingFile,"censorate.accounting.v1",now);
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
Json readback(const string& file,const string& inventory,uint64_t now) {
    auto doc=input(file,"censorate.switch.v1",now);
    const auto bytes=ConfigFile(inventory).bytes();
    const auto target=controller::document(bytes,true);
    require(doc.at("target")==target.at("target"),"Observed switch differs from the target inventory.");
    doc["schema"]="censorate.readback.v1";
    doc["targetSha256"]=digest(bytes);
    validateReadback(doc,doc.at("issued"));
    return doc;
}

// Serialize cooperating writers on the directory. Never overwrite a file
// outside the same issuer, source and stream. Preserve the source timestamp.
bool publish(const fs::path& path,const Signer& signer,const Json& doc) {
    auto dir=path.has_parent_path()?path.parent_path():fs::path(".");
    string name=path.filename();
    require(!name.empty() && name!="." && name!="..");
    ConfigFile lock(dir);
    struct stat info{};
    require(!fstat(lock.fd,&info) && S_ISDIR(info.st_mode) && info.st_uid==geteuid() &&
            !(info.st_mode&077) && !flock(lock.fd,LOCK_EX|LOCK_NB),"Use an owned, private output directory.");
    bool exists=fstatat(lock.fd,name.c_str(),&info,AT_SYMLINK_NOFOLLOW)==0;
    require(exists || errno==ENOENT);
    if(exists) {
        SignedFeed validator;
        validator.configure(path,signer.pin);
        auto prior=validator.previousDocument(ConfigFile(path).bytes(true));
        for(auto k:{"schema","site","interface","NAS-Identifier"})
            require(prior.at(k)==doc.at(k),"Use a separate output for each issuer and scope.");
        if(prior==doc)return false;
        require(prior.at("sequence")<doc.at("sequence") && prior.at("issued")<=doc.at("issued"),
                "The collection is older or its sequence was reused.");
    }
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
}

int main(int argc,char** argv) {
    using namespace app;
    try {
        require(geteuid()!=0 && getuid()==geteuid() && getgid()==getegid(),"Use an ordinary account.");
        const rlimit noCore{0,0};
        require(!setrlimit(RLIMIT_CORE,&noCore));
        umask(0077);
        string mode=argc>1?argv[1]:"";
        const bool watch=argc==7 && string_view(argv[6])=="--watch";
        if(mode=="pin" && argc==3) {
            std::cout<<Signer(argv[2]).pin<<'\n';
            return 0;
        }
        if((mode!="radius" && mode!="readback") || (!watch && argc!=6)) {
            std::cerr<<usage;
            return 2;
        }
        Signer key(argv[2]);
        bool failed=false;
        do {
            try {
                auto now=std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
                auto doc=mode=="radius"?radius(argv[3],argv[4],now):readback(argv[3],argv[4],now);
                if(publish(argv[5],key,doc) || failed)
                    std::cout<<doc.at("schema")<<" ready, sequence "<<doc.at("sequence")<<std::endl;
                failed=false;
            } catch(const std::exception&) {
                if(!watch)throw;
                if(!failed)std::cerr<<"Source unavailable or rejected. Check scope, time, sequence and permissions. Retrying.\n";
                failed=true;
            }
            if(watch)std::this_thread::sleep_for(std::chrono::seconds(1));
        } while(watch);
        return 0;
    } catch(const Json::exception&) {
        std::cerr<<"Invalid source fields or JSON.\n";
    } catch(const std::exception& e) {
        std::cerr<<"Cannot publish: "<<e.what()<<'\n';
    }
    return 1;
}

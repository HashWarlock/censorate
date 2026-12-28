// Stream classic PCAP into one JSON event per frame.
#include "censorate.hpp"

using namespace censorate;
static int analyze(FILE* in,bool incidents) {
    char head[24];
    if(std::fread(head,1,24,in)!=24) return 2;
    Buf h(head,24);
    auto magic=u32(h,0);
    bool le=magic==0xd4c3b2a1 || magic==0x4d3cb2a1;
    bool nano=magic==0x4d3cb2a1 || magic==0xa1b23c4d;
    if(!le && !nano && magic!=0xa1b2c3d4) return 2;
    auto read=[le](Buf s,size_t i)->uint32_t {
        if(!le) return u32(s,i);
        return u8(s,i)+(u8(s,i+1)<<8)+(u8(s,i+2)<<16)+(uint32_t(u8(s,i+3))<<24);
    };
    unsigned link=read(h,20)&65535;
    if(link!=1 && link!=0 && link!=108 && link!=101 && link!=228 && link!=229 && link!=113 && link!=276) return 2;
    Decoder decoder;
    decoder.match_targets=incidents;
    for(;;) {
        size_t got=std::fread(head,1,16,in);
        if(!got) return std::ferror(in)?2:0;
        if(got!=16) return 2;
        size_t cap=read(h,8), wire=read(h,12);
        if(cap>262144 || cap>wire) return 2;
        string frame(cap,'\0');
        if(std::fread(frame.data(),1,cap,in)!=cap) return 2;
        if(read(h,4)>=(nano?1000000000u:1000000u)) return 2;
        uint64_t us=uint64_t(read(h,0))*1000000+read(h,4)/(nano?1000:1);
        auto event=decoder.frame(frame,us,wire,link);
        if(std::puts(event.to_json(incidents).c_str())<0 || std::fflush(stdout)) return 2;
    }
}
int main(int argc,char** argv) {
    bool incidents=argc==3 && string_view(argv[1])=="-i" && string_view(argv[2])=="-";
    if(argc>2 && !incidents) return 2;
    FILE* in=incidents || argc==1 || string_view(argv[1])=="-"?stdin:std::fopen(argv[1],"rb");
    if(!in) {std::perror("capture");return 2;}
    int rc=analyze(in,incidents);
    if(rc) std::fprintf(stderr,"Invalid or truncated capture. Expected supported classic PCAP.\n");
    if(in!=stdin) std::fclose(in);
    return rc;
}

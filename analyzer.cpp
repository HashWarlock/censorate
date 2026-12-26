// Streaming classic PCAP -> one evidence-bearing JSON object per Ethernet frame.
#include <cstdio>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>
#include <map>
#include <algorithm>
using std::string;
using std::string_view;
using std::to_string;
using std::vector;
using std::map;

struct Rule { string_view op, title, meaning, confidence; };
#ifdef FTLC_CSV
constexpr Rule rules[] = __load("intents.csv");
#else
constexpr Rule rules[] = {
#include "build/intents.inc"
};
#endif

using Buf = string_view;
static int u8(Buf b, size_t i) { return (unsigned char)b[i]; }
static int u16(Buf b, size_t i) { return u8(b,i)*256 + u8(b,i+1); }
static uint32_t u32(Buf b, size_t i) { return uint32_t(u16(b,i))*65536u + u16(b,i+2); }
static string hex(unsigned v, int width=2) {
    char s[16];
    std::snprintf(s,sizeof s,"%0*x",width,v);
    return s;
}
static string addr(Buf b, size_t i, int n=4) {
    string s;
    for (int k=0;k<n;k+=(n==16?2:1)) {
        if (k) s+= n==4 ? "." : ":";
        if (n==4) s+=to_string(u8(b,i+k));
        else if (n==6) s+=hex(u8(b,i+k));
        else s+=hex(u16(b,i+k),1);
    }
    return s;
}
static string json(Buf s) {
    string out="\"";
    for (unsigned char c:s) {
        if(c=='"' || c=='\\') out+='\\';
        if(c<32 || c>=127) out+="\\u00"+hex(c);
        else out+=char(c);
    }
    return out+"\"";
}
struct Layer {string name, detail; size_t size;};
struct Packet {
    unsigned id=0, flow=0, peer=0;
    uint64_t ts=0;
    string src, dst, op="OTHER", evidence, context;
    vector<Layer> layers;
    void layer(string name, size_t n, string detail) {
        layers.push_back({name,detail,n});
    }
    void set(string code, string detail) { op=code; evidence=detail; }
    void emit(size_t n) {
        size_t used=0;
        for(auto &l:layers) used+=l.size;
        if(used<n) layer("Other",n-used,op=="INCOMPLETE"?"Unparsed bytes":"Padding or unparsed data");
        string line="{\"id\":"+to_string(id)+",\"us\":"+to_string(ts)+",\"size\":"+to_string(n)
            +",\"src\":"+json(src)+",\"dst\":"+json(dst)+",\"flow\":"+to_string(flow)
            +",\"related\":"+to_string(peer)+",\"op\":"+json(op)+",\"evidence\":"+json(evidence)
            +",\"context\":"+json(context)+",\"layers\":[";
        for(size_t i=0;i<layers.size();i++) {
            auto &l=layers[i];
            if(i) line+=",";
            line+="{\"name\":"+json(l.name)+",\"n\":"+to_string(l.size)+",\"detail\":"+json(l.detail)+"}";
        }
        line+="]";
        for(const auto &r:rules) if(op==r.op) {
            line+=",\"title\":"+json(r.title)+",\"meaning\":"+json(r.meaning)+",\"confidence\":"+json(r.confidence);
            break;
        }
        std::puts((line+"}").c_str());
        std::fflush(stdout);
    }
};
struct Pending { string data; uint32_t next=0; unsigned first=0; };
struct Flow {
    unsigned id=0, syn=0, synack=0, request=0, query=0;
    uint32_t isn=0, peer_isn=0;
    uint64_t last=0;
    int tx=-1, qtype=0;
    bool tls=false, opened=false;
    string origin, resource, qname, host;
    Pending pending[2];
};
struct Answer { string name; unsigned frame; uint64_t until; };
static map<string,Flow> flows;
static map<string,Answer> answers;
static unsigned serial=0;

static Flow& track(Packet &p, string protocol, bool syn, uint32_t seq) {
    auto key=protocol+" "+std::min(p.src,p.dst)+" "+std::max(p.src,p.dst);
    if(flows.size()>=2048 && !flows.contains(key)) flows.clear();
    auto &f=flows[key];
    if(!f.id || p.ts<f.last || p.ts-f.last>120000000 ||
       (syn && (f.origin!=p.src || f.isn!=seq || f.opened))) {
        f=Flow{};
        f.id=++serial;
        f.origin=p.src;
    }
    f.last=p.ts;
    p.flow=f.id;
    return f;
}

// Limited to a single uncompressed IN question and an optional first A or AAAA answer.
static bool dns(Packet &p, Buf b, Flow &f, const string &client) {
    if(b.size()<17 || u16(b,4)!=1 || (u16(b,2)&0x7a00)) return false;
    int id=u16(b,0), rc=u8(b,3)&15;
    bool reply=u8(b,2)&128;
    size_t i=12;
    string name;
    while(i<b.size() && b[i]) {
        int len=u8(b,i++);
        if(len>63 || i+len>=b.size() || i+len>266) return false;
        if(!name.empty()) name+='.';
        name+=b.substr(i,len);
        i+=len;
    }
    if(name.empty() || i+5>b.size() || u16(b,i+3)!=1) return false;
    int type=u16(b,i+1);
    i+=5;
    string detail="ID "+to_string(id)+" / "+(reply?"Response":"Query")+" / "+(type==1?"A":type==28?"AAAA":to_string(type))+" "+name;
    string op="DNS_OTHER";
    bool address=type==1 || type==28;
    if(address && !reply && !rc && u16(b,6)==0) {
        op=type==1?"DNS_A":"DNS_AAAA";
        f.qtype=type;
        f.query=p.id; f.tx=id; f.qname=name; f.origin=p.src;
    } else if(address && reply) {
        bool matched=f.qtype==type && f.tx==id && f.qname==name && p.dst==f.origin && f.query;
        if(matched) {
            p.peer=f.query;
            p.context="Matches query #"+to_string(f.query)+" for "+name;
            f.query=0;
        }
        if(rc==3) { op="DNS_NX"; detail+=" / NXDOMAIN"; }
        int width=type==1?4:16;
        if(!rc && u16(b,6)>0 && i+12+width<=b.size() && u16(b,i)==0xc00c &&
           u16(b,i+2)==type && u16(b,i+4)==1 && u16(b,i+10)==width) {
            string ip=addr(b,i+12,width);
            if(type==28) ip="["+ip+"]";
            detail+=" / "+ip;
            op=type==1?"DNS_ANSWER":"DNS_IPV6";
            if(answers.size()>=2048) answers.clear();
            if(matched) answers[client+" "+ip]={name,p.id,p.ts+1000000ULL*u32(b,i+6)};
        }
    }
    p.set(op,detail);
    p.layer("DNS",b.size(),detail);
    return true;
}

static string sni(Buf hello) {
    // ClientHello body after the handshake header.
    size_t i=34;
    if(i>=hello.size()) return "";
    i+=1+u8(hello,i);
    if(i+2>hello.size()) return "";
    i+=2+u16(hello,i);
    if(i>=hello.size()) return "";
    i+=1+u8(hello,i);
    if(i+2>hello.size() || i+2+u16(hello,i)!=hello.size()) return "";
    i+=2;
    while(i+4<=hello.size()) {
        int type=u16(hello,i), len=u16(hello,i+2);
        i+=4;
        if(i+len>hello.size()) break;
        if(type==0 && len>=6 && u16(hello,i)==len-2 && !u8(hello,i+2) && u16(hello,i+3)==len-5)
            return string(hello.substr(i+5,len-5));
        i+=len;
    }
    return "";
}

// Retain only one unfinished, in-order TLS record per direction.
static bool tls(Packet &p, Buf bytes, Flow &f, uint32_t seq) {
    auto &q=f.pending[p.src==f.origin ? 0 : 1];
    if(!q.data.empty() && q.next!=seq) {q=Pending{}; return false;}
    string joined;
    size_t n=bytes.size();
    if(!q.data.empty()) {
        joined=q.data;
        joined+=bytes;
        bytes=joined;
        p.peer=q.first;
        p.context="Continues TLS record from #"+to_string(q.first);
        q=Pending{};
    }
    string note, op;
    int count=0;
    while(bytes.size()>=5) {
        int kind=u8(bytes,0), len=u16(bytes,3);
        if(kind<20 || kind>23 || u8(bytes,1)!=3 || u8(bytes,2)>3 || len>18432) break;
        if(!f.tls && (kind!=22 || len<38 || bytes.size()<6 ||
            (u8(bytes,5)!=1 && u8(bytes,5)!=2))) break;
        if(bytes.size()<size_t(5+len)) {
            q={string(bytes),uint32_t(seq+n),p.peer?p.peer:p.id};
            if(op.empty()) {
                op="TLS_PART";
                note=to_string(bytes.size())+" of "+to_string(5+len)+" record bytes";
            } else note+=" / next record split";
            break;
        }
        auto body=bytes.substr(5,len);
        if(kind==22 && len>=38 && (u8(body,0)==1 || u8(body,0)==2) &&
            (u32(body,0)&0xffffff)==unsigned(len-4) && u8(body,4)==3) {
            f.tls=true;
            bool client=u8(body,0)==1;
            op=client?"TLS_CLIENT":"TLS_SERVER";
            note=client?"ClientHello":"ServerHello";
            if(client) {
                f.host=sni(body.substr(4));
                if(!f.host.empty()) note+=" / SNI "+f.host;
            }
        } else if(!f.tls) return false;
        else if(kind==23 && (op.empty() || op=="TLS_OTHER")) {
            op="TLS_PROTECTED"; note="Outer type 23 / protected contents";
        } else if(op.empty()) {
            op="TLS_OTHER"; note="Record type "+to_string(kind);
        }
        ++count;
        bytes.remove_prefix(5+len);
    }
    if(op.empty()) return false;
    if(count>1) note+=" / "+to_string(count)+" records";
    if(p.context.empty() && !f.host.empty() && op!="TLS_CLIENT")
        p.context="Server name seen in ClientHello: "+f.host;
    p.set(op,note);
    p.layer("TLS",n,note);
    return true;
}

static bool http(Packet &p, Buf b, Flow &f) {
    auto end=b.find("\r\n");
    if(end==Buf::npos || end>2048) return false;
    auto line=b.substr(0,end);
    string detail(line);
    if(line.starts_with("GET ") && (line.ends_with(" HTTP/1.1") || line.ends_with(" HTTP/1.0")) && line.size()>13) {
        auto path=line.substr(4,line.size()-13);
        f.resource=string(path.substr(0,path.find('?')));
        f.request=p.id;
        f.origin=p.src;
        detail="GET "+f.resource+" "+string(line.substr(line.size()-8));
        p.set("HTTP_GET",detail);
    } else if(line.size()>=12 && (line.starts_with("HTTP/1.1 ") || line.starts_with("HTTP/1.0 ")) &&
              line.find_first_not_of("0123456789",9)>=12 && (line.size()==12 || line[12]==' ')) {
        auto status=line.substr(9,3);
        p.set(status=="404"?"HTTP_404":status[0]=='2'?"HTTP_2XX":"HTTP_STATUS",detail);
        if(f.request && f.origin==p.dst) {
            p.peer=f.request;
            p.context="Response to GET "+f.resource+" in #"+to_string(f.request);
            if(status[0]!='1') f.request=0;
        }
    } else return false;
    p.layer("HTTP",b.size(),detail);
    return true;
}

static void decode(Packet &p, Buf b) {
    p.set("INCOMPLETE","Check captured length and header boundaries");
    if(b.size()<14) return;
    int proto=u16(b,12);
    p.src=addr(b,6,6); p.dst=addr(b,0,6);
    p.layer("Ethernet",14,p.src+" > "+p.dst);
    b.remove_prefix(14);
    if(proto==0x8100 || proto==0x88a8) {
        if(b.size()<4) return;
        p.layer("VLAN",4,"VLAN ID "+to_string(u16(b,0)&4095));
        proto=u16(b,2); b.remove_prefix(4);
    }
    if(proto==0x806) {
        if(b.size()<28) return;
        if(u16(b,0)!=1 || u16(b,2)!=0x800 || u16(b,4)!=0x0604 || (u16(b,6)!=1 && u16(b,6)!=2)) {
            p.set("OTHER","Unsupported ARP type");return;
        }
        p.src=addr(b,14); p.dst=addr(b,24);
        bool req=u16(b,6)==1;
        p.set(req?(p.src==p.dst?"ARP_ANNOUNCE":"ARP_WHO"):"ARP_REPLY",
            req?"Who has "+p.dst+"? Tell "+p.src:p.src+" is at "+addr(b,8,6));
        p.layer("ARP",28,p.evidence);
        track(p,"ARP",false,0);
        return;
    }
    bool ipv6=proto==0x86dd;
    if(proto==0x800) {
        if(b.size()<20 || (u8(b,0)>>4)!=4) return;
        size_t h=(u8(b,0)&15)*4, len=u16(b,2);
        if(h<20 || h>len || len>b.size()) return;
        p.src=addr(b,12); p.dst=addr(b,16);
        proto=u8(b,9);
        p.layer("IPv4",h,p.src+" > "+p.dst+" / TTL "+to_string(u8(b,8)));
        if(u16(b,6)&0x3fff) {p.set("OTHER","IPv4 fragment");return;}
        b=b.substr(h,len-h);
    } else if(proto==0x86dd) {
        if(b.size()<40 || (u8(b,0)>>4)!=6 || size_t(u16(b,4))+40>b.size()) return;
        p.src="["+addr(b,8,16)+"]"; p.dst="["+addr(b,24,16)+"]";
        proto=u8(b,6);
        p.layer("IPv6",40,p.src+" > "+p.dst+" / Hop limit "+to_string(u8(b,7)));
        b=b.substr(40,u16(b,4));
    } else { p.set("OTHER","EtherType 0x"+hex(proto,4)); return; }
    if(proto==(ipv6?58:1)) {
        if(b.size()<8) return;
        int type=u8(b,0), code=u8(b,1);
        string info="Type "+to_string(type)+" / Code "+to_string(code);
        string op="ICMP_OTHER", key=ipv6?"ICMPv6":"ICMP";
        bool echo=type==(ipv6?128:8), reply=type==(ipv6?129:0);
        if((echo||reply) && !code) {
            op=echo?"ICMP_REQUEST":"ICMP_REPLY";
            key+=" "+to_string(u16(b,4));
            info+=" / ID "+to_string(u16(b,4))+" / Seq "+to_string(u16(b,6));
        } else if(type==(ipv6?1:3)) op="ICMP_UNREACH";
        else if(type==(ipv6?3:11)) op="ICMP_EXPIRED";
        p.set(op,info);
        p.layer(ipv6?"ICMPv6":"ICMP",b.size(),info);
        auto &f=track(p,key,false,0);
        if(echo && !code) {
            f.request=p.id; f.origin=p.src; f.tx=u16(b,6);
        } else if(reply && !code && f.request && f.origin==p.dst && f.tx==u16(b,6)) {
            p.peer=f.request;
            p.context="Echo request #"+to_string(f.request);
            f.request=0;
        }
        return;
    }
    if(proto!=6 && proto!=17) {p.set("OTHER","IP protocol "+to_string(proto));return;}
    if(b.size()<(proto==6?20u:8u)) return;
    string src=p.src,dst=p.dst;
    int sport=u16(b,0), dport=u16(b,2);
    p.src+=":"+to_string(sport); p.dst+=":"+to_string(dport);
    string ports=to_string(sport)+" > "+to_string(dport);
    if(proto==17) {
        size_t len=u16(b,4);
        if(len<8 || len>b.size()) return;
        p.layer("UDP",8,ports+" / Length "+to_string(len));
        auto &f=track(p,"UDP",false,0);
        b=b.substr(8,len-8);
        if((sport==53 || dport==53) && dns(p,b,f,dst)) return;
        p.set("UDP_DATA",ports+" / "+to_string(b.size())+" payload bytes");
        if(!b.empty()) p.layer("Payload",b.size(),"Unknown application");
        return;
    }
    size_t h=(u8(b,12)>>4)*4;
    if(h<20 || h>b.size()) return;
    int flags=u8(b,13);
    uint32_t seq=u32(b,4), ack=u32(b,8);
    bool syn=flags&2, a=flags&16, rst=flags&4, fin=flags&1;
    string names;
    const char *labels[]={"FIN","SYN","RST","PSH","ACK","URG","ECE","CWR"};
    for(int i=0;i<8;i++) if(flags&(1<<i)) { if(!names.empty()) names+="+"; names+=labels[i]; }
    string detail=ports+" / "+names+" / Seq "+to_string(seq);
    if(a) detail+=" / Ack "+to_string(ack);
    p.layer("TCP",h,detail);
    auto &f=track(p,"TCP",syn&&!a,seq);
    b.remove_prefix(h);
    if(rst) {
        if(!f.opened && f.syn && a && ack==f.isn+1 && p.dst==f.origin) {
            p.set("TCP_REFUSED",detail);
            p.peer=f.syn; p.context="Reset answers SYN #"+to_string(f.syn);
        } else p.set("TCP_RESET",detail);
        f.id=0;
    } else if(syn && !a) {
        f.syn=p.id; f.isn=seq;
        p.set("TCP_SYN",detail);
        auto it=answers.find(src+" "+dst);
        if(it!=answers.end() && it->second.until>p.ts) {
            p.peer=it->second.frame;
            p.context="Destination matches "+it->second.name+" in DNS #"+to_string(p.peer)+" (possible link)";
        }
    } else if(syn && a) {
        if(f.syn && f.origin==p.dst && ack==f.isn+1) {
            f.synack=p.id; f.peer_isn=seq;
            p.peer=f.syn; p.context="Acknowledges the SYN in #"+to_string(f.syn);
        }
        p.set("TCP_SYNACK",detail);
    } else {
        bool opening=!f.opened && f.synack && a && p.src==f.origin && seq==f.isn+1 && ack==f.peer_isn+1;
        if(opening) f.opened=true;
        if(!b.empty()) {
            if(tls(p,b,f,seq) || (!f.tls && http(p,b,f))) return;
            p.set("TCP_DATA",detail);
        } else if(fin) p.set("TCP_FIN",detail);
        else if(opening) {
            p.set("TCP_OPEN",detail); p.peer=f.synack;
            p.context="Follows SYN #"+to_string(f.syn)+" and SYN-ACK #"+to_string(f.synack);
        } else if(a) p.set("TCP_ACK",detail);
        else p.set("OTHER",detail);
    }
    if(!b.empty()) p.layer("Payload",b.size(),"Unclassified data");
}
static int analyze(FILE* in) {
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
    if((read(h,20)&65535)!=1) return 2;
    unsigned id=0;
    for(;;) {
        size_t got=std::fread(head,1,16,in);
        if(!got) return std::ferror(in)?2:0;
        if(got!=16) return 2;
        size_t cap=read(h,8), wire=read(h,12);
        if(cap>262144 || cap>wire) return 2;
        string frame(cap,'\0');
        if(std::fread(frame.data(),1,cap,in)!=cap) return 2;
        Packet p;
        p.id=++id;
        p.ts=uint64_t(read(h,0))*1000000+read(h,4)/(nano?1000:1);
        if(cap<wire) p.set("INCOMPLETE","Capture shorter than wire length");
        else decode(p,frame);
        p.emit(cap);
    }
}
int main(int argc,char** argv) {
    if(argc>2) return 2;
    FILE* in=argc==1 || string_view(argv[1])=="-"?stdin:std::fopen(argv[1],"rb");
    if(!in) {std::perror("capture");return 2;}
    int rc=analyze(in);
    if(rc) std::fprintf(stderr,"Invalid or truncated capture. Expected classic Ethernet PCAP.\n");
    if(in!=stdin) std::fclose(in);
    return rc;
}

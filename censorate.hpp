#pragma once
// Reusable packet analysis. Construct one Decoder per capture.
#include <cstdio>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>
#include <map>
#include <algorithm>
namespace censorate {
using std::string;
using std::string_view;
using std::to_string;
using std::vector;
using std::map;

struct Rule { string_view op, title, meaning, confidence; };
#ifdef CENSORATE_PORTABLE
#include "build/wire.inc"
#else
__import("wire.censorate");
#endif
#ifndef CENSORATE_PORTABLE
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
    size_t size=0;
    void finish(size_t n) {
        size=n;
        size_t used=0;
        for(auto &l:layers) used+=l.size;
        if(used<n) layer("Other",n-used,op=="INCOMPLETE"?"Unparsed bytes":"Padding or unparsed data");
    }
    string to_json() const {
        string line="{\"id\":"+to_string(id)+",\"us\":"+to_string(ts)+",\"size\":"+to_string(size)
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
        return line+"}";
    }
};
struct Pending { string data; uint32_t next=0; unsigned first=0; };
struct Flow {
    uint64_t last=0;
    string origin, resource, qname, host;
    Pending pending[2];
    unsigned id=0, syn=0, synack=0, request=0, query=0;
    uint32_t isn=0, peer_isn=0;
    int tx=-1, qtype=0;
    bool tls=false, opened=false;
};
struct Answer { string name; unsigned frame; uint64_t until; };
class Decoder {
    map<string,Flow> flows;
    map<string,Answer> answers;
    unsigned serial=0, number=0;

    Flow& track(Packet &p, string protocol, bool syn, uint32_t seq) {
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
    bool dns(Packet &p, Buf b, Flow &f, const string &client) {
        WireDns header;
        if(!WireDns::read(b,header) || b.size()<17 || header.f_questions!=1 || (header.f_flags&0x7a00)) return false;
        int id=header.f_id, rc=header.f_flags&15;
        bool reply=header.f_flags&0x8000;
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
        if(address && !reply && !rc && header.f_answers==0) {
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
            if(!rc && header.f_answers>0 && i+12+width<=b.size() && u16(b,i)==0xc00c &&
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
        WireTls record;
        while(WireTls::read(bytes,record)) {
            int kind=record.f_kind, len=record.f_length;
            if(kind<20 || kind>23 || record.f_major!=3 || record.f_minor>3 || len>18432) break;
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

    void decode(Packet &p, Buf b, unsigned link) {
        p.set("INCOMPLETE","Check captured length and header boundaries");
        unsigned proto=0;
        if(link==1) {
            WireEthernet eth;
            if(!WireEthernet::read(b,eth)) return;
            proto=eth.f_type;
            p.src=addr(b,6,6); p.dst=addr(b,0,6);
            p.layer("Ethernet",14,p.src+" > "+p.dst);
            b.remove_prefix(14);
        } else if(link==113 || link==276) {
            unsigned skip=link==113?16:20;
            if(b.size()<skip) return;
            proto=u16(b,link==113?14:0);
            p.layer(link==113?"Linux SLL":"Linux SLL2",skip,"Capture link header");
            b.remove_prefix(skip);
        } else if(link==0 || link==108 || link==101 || link==228 || link==229) {
            if(link==0 || link==108) {
                if(b.size()<4) return;
                p.layer("Loopback",4,"Capture link header");
                b.remove_prefix(4);
            }
            if(b.empty()) return;
            int version=u8(b,0)>>4;
            proto=version==4?0x800:version==6?0x86dd:0;
        } else { p.set("OTHER","Unsupported link"); return; }
        for(int depth=0;proto==0x8100 || proto==0x88a8;++depth) {
            if(depth==4) {p.set("OTHER","VLAN nesting limit");return;}
            WireVlan tag;
            if(!WireVlan::read(b,tag)) return;
            p.layer("VLAN",4,"VLAN ID "+to_string(tag.f_tci&4095));
            proto=tag.f_type; b.remove_prefix(4);
        }
        if(proto==0x806) {
            WireArp arp;
            if(!WireArp::read(b,arp)) return;
            if(arp.f_hardware!=1 || arp.f_protocol!=0x800 || arp.f_widths!=0x0604 ||
               (arp.f_opcode!=1 && arp.f_opcode!=2)) {
                p.set("OTHER","Unsupported ARP type");return;
            }
            p.src=addr(b,14); p.dst=addr(b,24);
            bool req=arp.f_opcode==1;
            p.set(req?(p.src==p.dst?"ARP_ANNOUNCE":"ARP_WHO"):"ARP_REPLY",
                req?"Who has "+p.dst+"? Tell "+p.src:p.src+" is at "+addr(b,8,6));
            p.layer("ARP",28,p.evidence);
            track(p,"ARP",false,0);
            return;
        }
        bool ipv6=proto==0x86dd;
        if(proto==0x800) {
            WireIPv4 ip;
            if(!WireIPv4::read(b,ip) || (ip.f_vihl>>4)!=4) return;
            size_t h=(ip.f_vihl&15)*4, len=ip.f_length;
            if(h<20 || h>len || len>b.size()) return;
            p.src=addr(b,12); p.dst=addr(b,16);
            proto=ip.f_protocol;
            p.layer("IPv4",h,p.src+" > "+p.dst+" / TTL "+to_string(ip.f_ttl));
            if(ip.f_fragment&0x3fff) {p.set("OTHER","IPv4 fragment");return;}
            b=b.substr(h,len-h);
        } else if(proto==0x86dd) {
            WireIPv6 ip;
            if(!WireIPv6::read(b,ip) || (ip.f_version>>4)!=6 || 40+ip.f_length>b.size()) return;
            p.src="["+addr(b,8,16)+"]"; p.dst="["+addr(b,24,16)+"]";
            proto=ip.f_next;
            p.layer("IPv6",40,p.src+" > "+p.dst+" / Hop limit "+to_string(ip.f_hops));
            b=b.substr(40,ip.f_length);
            for(int depth=0;proto==0 || proto==43 || proto==60 || proto==44 || proto==51;++depth) {
                if(depth==8) {p.set("OTHER","IPv6 extension limit");return;}
                WireIpExtension ext;
                if(!WireIpExtension::read(b,ext)) return;
                unsigned len=proto==44?8:proto==51?(ext.f_length+2)*4:(ext.f_length+1)*8;
                if(len>b.size() || (proto==51 && len<12)) return;
                p.layer("IPv6 ext",len,"Type "+to_string(proto)+" / Next "+to_string(ext.f_next));
                if(proto==44 && (u16(b,2)&0xfff9)) {p.set("OTHER","IPv6 fragment");return;}
                b.remove_prefix(len);
                proto=ext.f_next;
            }
        } else { p.set("OTHER","EtherType 0x"+hex(proto,4)); return; }
        if(proto==(ipv6?58u:1u)) {
            WireIcmp icmp;
            if(!WireIcmp::read(b,icmp)) return;
            int type=icmp.f_type, code=icmp.f_code;
            string info="Type "+to_string(type)+" / Code "+to_string(code);
            string op="ICMP_OTHER", key=ipv6?"ICMPv6":"ICMP";
            bool echo=type==(ipv6?128:8), reply=type==(ipv6?129:0);
            if((echo||reply) && !code) {
                op=echo?"ICMP_REQUEST":"ICMP_REPLY";
                key+=" "+to_string(icmp.f_identifier);
                info+=" / ID "+to_string(icmp.f_identifier)+" / Seq "+to_string(icmp.f_sequence);
            } else if(type==(ipv6?1:3)) op="ICMP_UNREACH";
            else if(type==(ipv6?3:11)) op="ICMP_EXPIRED";
            p.set(op,info);
            p.layer(ipv6?"ICMPv6":"ICMP",b.size(),info);
            auto &f=track(p,key,false,0);
            if(echo && !code) {
                f.request=p.id; f.origin=p.src; f.tx=icmp.f_sequence;
            } else if(reply && !code && f.request && f.origin==p.dst && f.tx==int(icmp.f_sequence)) {
                p.peer=f.request;
                p.context="Echo request #"+to_string(f.request);
                f.request=0;
            }
            return;
        }
        if(proto!=6 && proto!=17) {p.set("OTHER","IP protocol "+to_string(proto));return;}
        WireTcp tcp{};
        WireUdp udp{};
        if(proto==6 ? !WireTcp::read(b,tcp) : !WireUdp::read(b,udp)) return;
        string src=p.src,dst=p.dst;
        unsigned sport=proto==6?tcp.f_source:udp.f_source, dport=proto==6?tcp.f_destination:udp.f_destination;
        p.src+=":"+to_string(sport); p.dst+=":"+to_string(dport);
        string ports=to_string(sport)+" > "+to_string(dport);
        if(proto==17) {
            size_t len=udp.f_length;
            if(len<8 || len>b.size()) return;
            p.layer("UDP",8,ports+" / Length "+to_string(len));
            auto &f=track(p,"UDP",false,0);
            b=b.substr(8,len-8);
            if((sport==53 || dport==53) && dns(p,b,f,dst)) return;
            p.set("UDP_DATA",ports+" / "+to_string(b.size())+" payload bytes");
            if(!b.empty()) p.layer("Payload",b.size(),"Unknown application");
            return;
        }
        size_t h=(tcp.f_offset>>4)*4;
        if(h<20 || h>b.size()) return;
        int flags=tcp.f_flags;
        uint32_t seq=tcp.f_sequence, ack=tcp.f_ack;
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

public:
    Packet frame(Buf bytes, uint64_t timestamp_us, size_t wire_length, unsigned link=1) {
        Packet p;
        p.id=++number;
        p.ts=timestamp_us;
        if(bytes.size()!=wire_length || bytes.size()>262144)
            p.set("INCOMPLETE","Capture shorter than wire length");
        else decode(p,bytes,link);
        p.finish(bytes.size());
        return p;
    }
};
} // namespace censorate

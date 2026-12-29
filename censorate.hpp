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
    unsigned id=0, flow=0, peer=0, httpTarget=0;
    uint64_t ts=0;
    string src, dst, op="OTHER", evidence, context;
    // Separate the observable link sender from routed endpoints. No inference of ownership.
    string sender, segment, address;
    bool arp_mismatch=false;
    vector<Layer> layers;
    vector<unsigned> extra_frames;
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
    string to_json(bool incident_input=false) const {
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
        if(!sender.empty() && op!="INCOMPLETE" && !address.empty()) {
            line+=",\"observation\":{\"mac\":"+json(sender)+",\"segment\":"+json(segment.empty()?"untagged":segment)
                +",\"address\":"+json(address=="0.0.0.0" || address=="[0:0:0:0:0:0:0:0]"?"":address)
                +",\"mismatch\":"+(arp_mismatch?"true":"false")+"}";
        }
        if(incident_input && httpTarget) line+=",\"httpTarget\":"+to_string(httpTarget);
        if(!extra_frames.empty()) {
            line+=",\"additionalFrames\":[";
            for(size_t i=0;i<extra_frames.size();++i) {
                if(i) line+=",";
                line+=to_string(extra_frames[i]);
            }
            line+="]";
        }
        for(const auto &r:rules) if(op==r.op) {
            line+=",\"title\":"+json(r.title)+",\"meaning\":"+json(r.meaning)+",\"confidence\":"+json(r.confidence);
            break;
        }
        return line+"}";
    }
};
// Limit fixed decoder state per direction and per flow. Heap payloads have separate bounds.
#ifdef CENSORATE_PORTABLE
#define CENSORATE_FITS(bytes)
#else
#define CENSORATE_FITS(bytes) [[layout::fits(bytes)]]
#endif
struct CENSORATE_FITS(16) Cursor { uint32_t next=0; bool started=false; uint64_t until=0; };
struct Pending {
    string data, present;
    vector<unsigned> frames;
    size_t filled=0;
    uint64_t until=0;
};
struct HttpRequest {
    unsigned frame;
    string resource;
};
struct CENSORATE_FITS(192) Flow {
    uint64_t last=0;
    string origin, qname, host;
    vector<HttpRequest> requests;
    Cursor cursor[2];
    uint32_t time_hi=0,time_lo=0;
    unsigned id=0, syn=0, synack=0, request=0, query=0;
    uint32_t isn=0, peer_isn=0;
    int tx=-1, qtype=0;
    bool tls=false, opened=false, ambiguous=false;
    void stop_matching() {
        requests.clear();
        ambiguous=true;
    }
};
#undef CENSORATE_FITS
struct Answer { string name; unsigned frame; uint64_t until; };
class Decoder {
    map<string,Flow> flows;
    map<string,Answer> answers;
    map<uint64_t,Pending> pending;
    uint64_t next_sweep=0;
    static constexpr size_t max_buffer=24*1024, max_streams=128, max_parts=32;
    static constexpr uint64_t stream_timeout=30000000;
    void expire(uint64_t now) {
        if(pending.empty() || (next_sweep>now && next_sweep-now<=1000000)) return;
        for(auto it=pending.begin();it!=pending.end();) {
            if(now>=it->second.until) it=pending.erase(it);
            else ++it;
        }
        next_sweep=now+1000000;
    }
    void forget(const Flow& f) {
        pending.erase(uint64_t(f.id)*2);
        pending.erase(uint64_t(f.id)*2+1);
    }
    unsigned serial=0, number=0;

    Flow& track(Packet &p, string protocol, bool syn, uint32_t seq) {
        auto key=protocol+" "+std::min(p.src,p.dst)+" "+std::max(p.src,p.dst);
        if(flows.size()>=2048 && !flows.contains(key)) {flows.clear(); pending.clear();}
        auto &f=flows[key];
        if(!f.id || p.ts<f.last || p.ts-f.last>120000000 ||
           (syn && (f.origin!=p.src || f.isn!=seq || f.opened))) {
            if(f.id) forget(f);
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
            if(type==0 && len>=6 && len<=258 && u16(hello,i)==len-2 && !u8(hello,i+2) && u16(hello,i+3)==len-5)
                return string(hello.substr(i+5,len-5));
            i+=len;
        }
        return "";
    }

    // A prefix alone is only a reason to wait, never proof of a protocol.
    static bool prefix(Buf data, Buf marker) {
        return data.starts_with(marker) || marker.starts_with(data);
    }

    static bool dhcp(Packet& p, Buf b, bool reply) {
        WireDhcp h;
        if(!WireDhcp::read(b,h) || h.f_op!=(reply?2u:1u) || h.f_hardware!=1 ||
           h.f_hwlen!=6 || h.f_cookie!=0x63825363) return false;
        unsigned message=0;
        bool end=false;
        for(size_t pos=240;pos<b.size();) {
            int code=u8(b,pos++);
            if(!code) continue;
            if(code==255) {end=true;break;}
            if(pos==b.size()) return false;
            size_t n=u8(b,pos++);
            if(pos+n>b.size()) return false;
            if(code==53) {
                if(message || n!=1) return false;
                message=u8(b,pos);
                if(!message) return false;
            }
            pos+=n;
        }
        if(!message || !end) return false;
        string type;
        if(!reply && message==1) type="DISCOVER";
        else if(!reply && message==3) type="REQUEST";
        else if(reply && message==2) type="OFFER";
        else if(reply && message==5) type="ACK";
        else if(reply && message==6) type="NAK";
        else return false;
        string detail=type+" / XID 0x"+hex(h.f_xid,8);
        p.set("DHCP_"+type,detail);
        p.layer("DHCP",b.size(),detail);
        return true;
    }

    static bool ntp(Packet& p, Buf b, Flow& f, unsigned sport, unsigned dport) {
        WireNtp h;
        if(!WireNtp::read(b,h) || b.size()%4 || h.f_stratum>16) return false;
        unsigned version=(h.f_flags>>3)&7, mode=h.f_flags&7;
        if(version!=3 && version!=4) return false;
        string detail="NTP v"+to_string(version);
        if(mode==3 && dport==123 && h.f_stratum==0 && !h.f_origin_hi && !h.f_origin_lo) {
            f.request=(h.f_transmit_hi || h.f_transmit_lo)?p.id:0;
            f.origin=p.src;
            f.time_hi=h.f_transmit_hi; f.time_lo=h.f_transmit_lo;
            detail+=" / Client request";
            p.set("NTP_REQUEST",detail);
        } else if(mode==4 && sport==123 && (h.f_transmit_hi || h.f_transmit_lo)) {
            if(f.request && p.dst==f.origin && h.f_origin_hi==f.time_hi && h.f_origin_lo==f.time_lo) {
                p.peer=f.request;
                p.context="Origin timestamp matches request #"+to_string(f.request);
                f.request=0;
            }
            detail+=" / Server reply / Stratum "+to_string(h.f_stratum);
            p.set("NTP_REPLY",detail);
        } else return false;
        p.layer("NTP",b.size(),detail);
        return true;
    }

    // RFC 9000 sections 16 and 17.2, RFC 9369 section 3. Only observable
    // long-header fields of the first packet. Do not retain CIDs or tokens.
    static bool quic(Packet& p, Buf b) {
        WireQuicLong h;
        if(!WireQuicLong::read(b,h) || (h.f_flags&0xc0)!=0xc0) return false;
        bool v2=h.f_version==0x6b3343cf;
        if(h.f_version!=1 && !v2) return false;
        size_t dcid=h.f_destination_length;
        if(dcid>20 || b.size()<7+dcid) return false;
        size_t scid=u8(b,6+dcid);
        size_t pos=7+dcid+scid;
        if(scid>20 || pos>b.size()) return false;
        auto read_length=[&](size_t& value) {
            if(pos>=b.size()) return false;
            size_t width=1u<<(u8(b,pos)>>6);
            if(width>b.size()-pos) return false;
            uint64_t x=u8(b,pos++)&63;
            for(size_t i=1;i<width;++i) x=(x<<8)|u8(b,pos++);
            if(x>b.size()-pos) return false;
            value=size_t(x);
            return true;
        };
        unsigned type=((h.f_flags>>4)+(v2?3:0))&3;
        string label=type==0?"Initial":type==1?"0-RTT":type==2?"Handshake":"Retry";
        string detail=string(v2?"v2 ":"v1 ")+label+" / DCID "+to_string(dcid)+" B / SCID "+to_string(scid)+" B";
        size_t remaining=b.size()-pos;
        if(type==3) {
            if(remaining<=16) return false; // Token followed by the 16-byte integrity tag.
            detail+=" / Token "+to_string(remaining-16)+" B";
        } else {
            if(type==0) {
                size_t token=0;
                if(!read_length(token)) return false;
                pos+=token;
                detail+=" / Token "+to_string(token)+" B";
            }
            // A protected packet must accommodate the 16-byte sample at offset 4.
            if(!read_length(remaining) || remaining<20) return false;
        }
        p.set(type==0?"QUIC_INITIAL":type==1?"QUIC_0RTT":type==2?"QUIC_HANDSHAKE":"QUIC_RETRY",detail);
        p.layer("QUIC",pos,detail);
        p.layer("Payload",remaining,type==3?"Retry token and integrity tag":"Protected QUIC packet bytes");
        if(pos+remaining<b.size()) p.layer("Other",b.size()-pos-remaining,"Remaining datagram bytes");
        return true;
    }

    // A Hello can cross record boundaries as well as TCP segments. Keep the
    // original wire bytes in the existing bounded TCP window until complete.
    enum class Hello { invalid, incomplete, complete };
    static Hello join_hello(Buf wire, string& body, size_t& used, int& count) {
        size_t target=0;
        while(count<32) {
            WireTls rec;
            if(!WireTls::read(wire,rec)) return Hello::incomplete;
            if(rec.f_kind!=22 || rec.f_major!=3 || rec.f_minor>3 || !rec.f_length ||
               rec.f_length>16384 || used+5+rec.f_length>max_buffer) return Hello::invalid;
            if(wire.size()<5+rec.f_length) return Hello::incomplete;
            body+=wire.substr(5,rec.f_length);
            used+=5+rec.f_length;
            wire.remove_prefix(5+rec.f_length);
            ++count;
            if(body.size()>=4) {
                if(!target) target=4+(u32(body,0)&0xffffff);
                if(target<38 || target>max_buffer || body.size()>target) return Hello::invalid;
                if(body.size()==target) return Hello::complete;
            }
        }
        return Hello::invalid;
    }

    // A confirmed TLS flow stays opaque. Retain only an unfinished message.
    static bool tls(Packet &p, Buf bytes, Flow &f, size_t n, size_t& keep) {
        string note, op;
        int count=0;
        while(!bytes.empty()) {
            int kind=u8(bytes,0);
            if(kind<20 || kind>23 || (!f.tls && kind!=22) ||
               (bytes.size()>=2 && u8(bytes,1)!=3) || (bytes.size()>=3 && u8(bytes,2)>3)) break;
            WireTls record;
            if(!WireTls::read(bytes,record) || (!f.tls && bytes.size()==5)) {
                keep=bytes.size();
                if(op.empty()) {op="TCP_PART"; note="Partial record header";}
                else note+=" / next header split";
                break;
            }
            unsigned len=record.f_length;
            if(len>18432 || (!f.tls && (!len || (u8(bytes,5)!=1 && u8(bytes,5)!=2)))) break;
            if(bytes.size()<5+len) {
                keep=bytes.size();
                if(op.empty()) {
                    op="TLS_PART";
                    note=to_string(bytes.size())+" of "+to_string(5+len)+" record bytes";
                } else note+=" / next record split";
                break;
            }
            auto body=bytes.substr(5,len);
            size_t consumed=5+len;
            int records=1;
            string joined;
            bool hello=kind==22 && len && (u8(body,0)==1 || u8(body,0)==2);
            if(hello && (len<4 || (u32(body,0)&0xffffff)>len-4)) {
                consumed=0;
                records=0;
                auto state=join_hello(bytes,joined,consumed,records);
                if(state==Hello::invalid) break;
                if(state==Hello::incomplete) {
                    if(bytes.size()>max_buffer) break;
                    keep=bytes.size();
                    if(op.empty()) {op="TCP_PART"; note="Waiting for the next TLS handshake record";}
                    else note+=" / split handshake";
                    break;
                }
                body=joined;
            }
            if(hello && body.size()>=38 && (u32(body,0)&0xffffff)==body.size()-4 && u8(body,4)==3) {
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
            count+=records;
            bytes.remove_prefix(consumed);
        }
        if(op.empty()) return false;
        if(count>1) note+=" / "+to_string(count)+" records";
        if(!f.host.empty() && op!="TLS_CLIENT") p.context="Server name seen in ClientHello: "+f.host;
        p.set(op,note);
        p.layer(op=="TCP_PART"?"Payload":"TLS",n,note);
        return true;
    }

    // Bounded exact equality within one decoder. Only opaque, never-reused
    // ordinals cross the private pipe. Do not add hosts or queries to evidence.
    map<string,unsigned> targets;
    unsigned next_target=0;
    unsigned http_target(Buf request, Buf fields, const Packet& packet) {
        string host;
        size_t pos=0;
        for(;;) {
            auto end=fields.find("\r\n",pos);
            if(end==Buf::npos || end>8192) return 0;
            if(end==pos) break;
            Buf line=fields.substr(pos,end-pos);
            pos=end+2;
            auto colon=line.find(':');
            if(!colon || colon==Buf::npos) return 0;
            for(unsigned char c:line.substr(0,colon))
                if(!((c>='A' && c<='Z') || (c>='a' && c<='z') || (c>='0' && c<='9') || c=='-' || c=='_')) return 0;
            for(unsigned char c:line) if((c<32 && c!='\t') || c==127) return 0;
            if(colon!=4) continue;
            string name(line.substr(0,colon));
            for(char& c:name) if(c>='A' && c<='Z') c+='a'-'A';
            if(name!="host") continue;
            if(!host.empty()) return 0;
            Buf value=line.substr(colon+1);
            auto start=value.find_first_not_of(" \t");
            if(start==Buf::npos) return 0;
            value=value.substr(start,value.find_last_not_of(" \t")-start+1);
            if(value.size()>261) return 0;
            for(char c:value) {
                if(c>='A' && c<='Z') c+='a'-'A';
                if(!(c>='a' && c<='z') && !(c>='0' && c<='9') && Buf(".-:[]").find(c)==Buf::npos) return 0;
                host+=c;
            }
        }
        if(host.empty() || request.find('#')!=Buf::npos) return 0;
        string key;
        for(auto& l:packet.layers) if(l.name=="VLAN") key+=l.detail+" ";
        key+=host+" "+string(request);
        auto found=targets.find(key);
        if(found!=targets.end()) return found->second;
        if(targets.size()>=2048) targets.clear();
        if(next_target==0xffffffffu) return 0;
        return targets[key]=++next_target;
    }

    bool text_protocol(Packet &p, Buf b, Flow &f, size_t n, size_t& keep) {
        bool ssh=prefix(b,"SSH-2.0-") || prefix(b,"SSH-1.99-");
        bool status=prefix(b,"HTTP/1.1 ") || prefix(b,"HTTP/1.0 ");
        string method;
        for(auto word:{"GET ","HEAD ","POST ","PUT ","DELETE ","OPTIONS ","PATCH "})
            if(prefix(b,word)) {method=word;break;}
        if(method.empty() && !ssh && !status) return false;
        auto end=b.find("\r\n");
        size_t limit=ssh?253:2048;
        if(end==Buf::npos) {
            if(b.size()>limit+1 || b.find('\n')!=Buf::npos) return false;
            keep=b.size();
            p.set("TCP_PART","Waiting for the end of the first line");
            p.layer("Payload",n,p.evidence);
            return true;
        }
        if(end>limit) return false;
        auto line=b.substr(0,end);
        for(unsigned char c:line) if(c<32 || c>126) return false;
        if(ssh) {
            auto banner=line.substr(0,line.find(' '));
            if(banner.size()<=(line.starts_with("SSH-2.0-")?8u:9u)) return false;
            p.set("SSH_BANNER",string(banner));
            p.layer("SSH",n,p.evidence);
            return true;
        }
        if(!method.empty() && line.size()>method.size()+9 &&
           (line.ends_with(" HTTP/1.1") || line.ends_with(" HTTP/1.0"))) {
            auto path=line.substr(method.size(),line.size()-method.size()-9);
            if(!path.starts_with("/") && !(method=="OPTIONS " && path=="*")) return false;
            if(path.find(' ')!=Buf::npos) return false;
            string resource=method+string(path.substr(0,path.find_first_of("?#")));
            if(match_targets) p.httpTarget=http_target(line.substr(0,line.size()-9),b.substr(end+2),p);
            // Only separately observed start lines go in the HTTP/1 FIFO.
            // Once order is ambiguous do not claim any more response links.
            if(f.requests.size()>=8 || (!f.requests.empty() && f.origin!=p.src)) f.stop_matching();
            if(!f.ambiguous) {
                f.origin=p.src;
                f.requests.push_back({p.id,resource});
            } else p.context="Request order unavailable";
            p.set(method=="GET "?"HTTP_GET":method=="POST "?"HTTP_POST":"HTTP_METHOD",
                  resource+" "+string(line.substr(line.size()-8)));
        } else if(status && line.size()>=12 && line.find_first_not_of("0123456789",9)>=12 &&
                  line[9]>='1' && line[9]<='5' && (line.size()==12 || line[12]==' ')) {
            auto code=line.substr(9,3);
            p.set(code=="404"?"HTTP_404":code[0]=='2'?"HTTP_2XX":
                  code[0]=='4'?"HTTP_4XX":code[0]=='5'?"HTTP_5XX":"HTTP_STATUS",string(line));
            if(!f.requests.empty() && f.origin==p.dst) {
                const auto& req=f.requests.front();
                p.peer=req.frame;
                p.context="Response to "+req.resource+" in #"+to_string(req.frame);
                if(code[0]!='1') f.requests.erase(f.requests.begin());
            }
            if(code=="101") f.stop_matching();
        } else return false;
        p.layer("HTTP",n,p.evidence);
        return true;
    }

    bool application(Packet& p, Buf b, Flow& f, size_t n, size_t& keep, bool resolver, const string& dst) {
        if(tls(p,b,f,n,keep)) return true;
        if(f.tls) return false;
        if(resolver) {
            if(b.size()<2 || (u16(b,0)>=17 && u16(b,0)<=24574 && b.size()<size_t(u16(b,0)+2))) {
                keep=b.size();
                p.set("TCP_PART","Waiting for length-prefixed message");
                p.layer("Payload",n,p.evidence);
                return true;
            }
            if(b.size()==size_t(u16(b,0)+2) && dns(p,b.substr(2),f,dst)) {
                p.layers.back().size=n;
                return true;
            }
        }
        return text_protocol(p,b,f,n,keep);
    }

    // Positions are relative to the first unconsumed sequence byte. Unsigned
    // subtraction handles wrap. No classification crosses an unfilled gap.
    void stream(Packet& p, Buf data, Flow& f, uint32_t seq, bool resolver, const string& dst) {
        int direction=p.src<p.dst?0:1;
        auto& cursor=f.cursor[direction];
        uint64_t key=uint64_t(f.id)*2+direction;
        if(cursor.until && p.ts>=cursor.until) {
            if(!f.requests.empty()) f.stop_matching();
            pending.erase(key);
            cursor=Cursor{};
        }
        if(!cursor.started) cursor={seq,true};
        string tcp_detail=p.layers.back().detail;
        auto limit=[&] {
            pending.erase(key);
            cursor={seq+uint32_t(data.size()),true};
            f.stop_matching();
            p.set("TCP_LIMIT","Reassembly budget reached");
            p.layer("Payload",data.size(),p.evidence);
        };
        auto repeat=[&] {
            p.set("TCP_REPEAT","No new sequence bytes");
            p.layer("Payload",data.size(),p.evidence);
        };
        uint32_t offset=seq-cursor.next;
        if(offset>=0x80000000u) {
            uint32_t old=cursor.next-seq;
            if(old>=data.size()) {repeat();return;}
            p.layer("Payload",old,"Earlier sequence range");
            data.remove_prefix(old);
            seq=cursor.next;
            offset=0;
        }
        Buf bytes=data;
        unsigned first=0;
        auto it=pending.find(key);
        if(offset || it!=pending.end()) {
            if(offset>max_buffer || offset+data.size()>max_buffer ||
               (it==pending.end() && pending.size()>=max_streams)) {limit();return;}
            auto& q=pending[key];
            if(q.data.size()<offset+data.size()) {
                q.data.resize(offset+data.size());
                q.present.resize(q.data.size());
            }
            bool added=false;
            for(size_t i=0;i<data.size();++i) {
                size_t pos=offset+i;
                if(q.present[pos]) {
                    if(q.data[pos]==data[i]) continue;
                    cursor.next+=uint32_t(q.data.size());
                    cursor.until=0;
                    pending.erase(key);
                    f.stop_matching();
                    p.set("TCP_CONFLICT","Overlap disagrees with buffered data");
                    p.layer("Payload",data.size(),p.evidence);
                    return;
                }
                q.present[pos]=1;
                q.data[pos]=data[i];
                ++q.filled;
                added=true;
            }
            if(!added) {repeat();return;}
            if(q.frames.size()>=max_parts) {limit();return;}
            q.frames.push_back(p.id);
            q.until=cursor.until=p.ts+stream_timeout;
            if(q.filled!=q.data.size()) {
                p.set("TCP_GAP",to_string(q.data.size()-q.filled)+" sequence bytes still missing");
                p.layer("Payload",data.size(),p.evidence);
                return;
            }
            bytes=q.data;
            first=q.frames.front();
        }
        size_t keep=0;
        if(!application(p,bytes,f,data.size(),keep,resolver,dst)) {
            p.set("TCP_DATA",tcp_detail);
            p.layer("Payload",data.size(),"Unclassified data");
        } else if(first) {
            if(!p.peer) p.peer=first;
            for(unsigned id:pending[key].frames)
                if(id!=p.id && id!=p.peer) p.extra_frames.push_back(id);
            string link=p.layers.back().name=="TLS"?"Continues TLS record from #":"Joins stream bytes with #";
            if(!p.context.empty() && !p.context.starts_with("Server name seen")) link=p.context+" / "+link;
            p.context=link+to_string(first);
        }
        cursor.next+=uint32_t(bytes.size()-keep);
        if(!keep) { cursor.until=0; pending.erase(key);return; }
        if(keep==bytes.size() && first) return;
        if(!first && pending.size()>=max_streams) {f.stop_matching();p.set("TCP_LIMIT","No free reassembly slot");cursor.next+=uint32_t(keep);return;}
        Pending next;
        next.frames.push_back(p.id); next.filled=keep;
        next.until=cursor.until=p.ts+stream_timeout;
        next.data=string(bytes.substr(bytes.size()-keep));
        next.present=string(keep,1);
        pending[key]=std::move(next);
    }

    void decode(Packet &p, Buf b, unsigned link) {
        p.set("INCOMPLETE","Check captured length and header boundaries");
        unsigned proto=0;
        if(link==1) {
            WireEthernet eth;
            if(!WireEthernet::read(b,eth)) return;
            proto=eth.f_type;
            p.src=addr(b,6,6); p.dst=addr(b,0,6);
            if(!(u8(b,6)&1) && p.src!="00:00:00:00:00:00") p.sender=p.src;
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
            if(!p.segment.empty()) p.segment+="/";
            p.segment+=to_string(tag.f_tci&4095);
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
            p.address=p.src;
            p.arp_mismatch=p.sender!=addr(b,8,6);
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
            p.address=p.src;
            p.layer("IPv4",h,p.src+" > "+p.dst+" / TTL "+to_string(ip.f_ttl));
            if(ip.f_fragment&0x3fff) {p.set("OTHER","IPv4 fragment");return;}
            b=b.substr(h,len-h);
        } else if(proto==0x86dd) {
            WireIPv6 ip;
            if(!WireIPv6::read(b,ip) || (ip.f_version>>4)!=6 || 40+ip.f_length>b.size()) return;
            p.src="["+addr(b,8,16)+"]"; p.dst="["+addr(b,24,16)+"]";
            proto=ip.f_next;
            p.address=p.src;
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
            if(!ipv6 && ((sport==67 && dport==68) || (sport==68 && dport==67)) && dhcp(p,b,sport==67)) return;
            if((sport==123 || dport==123) && ntp(p,b,f,sport,dport)) return;
            if(quic(p,b)) return;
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
        int direction=p.src<p.dst?0:1;
        if(syn && !f.cursor[direction].started) f.cursor[direction]={seq+1,true};
        if(rst) {
            if(!f.opened && f.syn && a && ack==f.isn+1 && p.dst==f.origin) {
                p.set("TCP_REFUSED",detail);
                p.peer=f.syn; p.context="Reset answers SYN #"+to_string(f.syn);
            } else p.set("TCP_RESET",detail);
            forget(f);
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
                stream(p,b,f,seq,sport==53 || dport==53,dst);
                if(fin) pending.erase(uint64_t(f.id)*2+direction);
                return;
            } else if(fin) p.set("TCP_FIN",detail);
            else if(opening) {
                p.set("TCP_OPEN",detail); p.peer=f.synack;
                p.context="Follows SYN #"+to_string(f.syn)+" and SYN-ACK #"+to_string(f.synack);
            } else if(a) p.set("TCP_ACK",detail);
            else p.set("OTHER",detail);
        }
        if(fin) pending.erase(uint64_t(f.id)*2+direction);
        if(!b.empty()) p.layer("Payload",b.size(),"Unclassified data");
    }

public:
    bool match_targets=false;
    Packet frame(Buf bytes, uint64_t timestamp_us, size_t wire_length, unsigned link=1) {
        Packet p;
        p.id=++number;
        p.ts=timestamp_us;
        expire(p.ts);
        if(bytes.size()!=wire_length || bytes.size()>262144)
            p.set("INCOMPLETE","Capture shorter than wire length");
        else decode(p,bytes,link);
        p.finish(bytes.size());
        return p;
    }
};
} // namespace censorate

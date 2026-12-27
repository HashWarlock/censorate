// Test-only client for the lab viewer's /next endpoint. Keep one Docker
// exec stream open across polls. Tokens arrive on stdin, never in argv.
#include <httplib.h>
#include <charconv>
#include <iostream>
#include <string>

static bool valid(const std::string& s) {
    return s.size()==64 && s.find_first_not_of("0123456789abcdef")==std::string::npos;
}
int main(int argc,char** argv) {
    if (argc!=2) return 2;
    std::string port=argv[1];
    unsigned n=0;
    auto end=port.data()+port.size();
    auto r=std::from_chars(port.data(),end,n);
    if (r.ec!=std::errc{} || r.ptr!=end || n<1024 || n>65535) return 2;
    httplib::Client client("127.0.0.1",n);
    client.set_connection_timeout(2);
    client.set_read_timeout(5);
    client.set_keep_alive(true);
    std::string key,session;
    while (std::cin>>key>>session) {
        if (!valid(key) || !valid(session)) return 2;
        httplib::Headers headers={{"Origin","http://127.0.0.1:"+port},
                                  {"X-Censorate-Key",key},{"X-Censorate-Session",session}};
        auto reply=client.Post("/next",headers,"","application/octet-stream");
        if (!reply || reply->body.size()>1024*1024) return 1;
        std::cout<<reply->status<<' '<<reply->body.size()<<'\n'
                 <<reply->get_header_value("X-Censorate-Dropped")<<'\n'
                 <<reply->get_header_value("X-Censorate-Stats")<<'\n'
                 <<reply->body<<std::flush;
    }
}

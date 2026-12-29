// Exercise retention and source discontinuities with a deterministic clock.
#include "../native/watch.hpp"
#include <cassert>
#include <iostream>

using namespace app;

static Json fact(unsigned i,uint64_t now) {
    return {{"id","lab-"+std::to_string(i)},{"port","port-"+std::to_string(i)},
            {"segment","30"},{"mac","02:00:00:00:00:11"},{"binding","matched"},
            {"state","active"},{"role","Print only"},{"managed",true},
            {"start",900u},{"updated",now},{"expires",now+60}};
}
static Json tick(SessionWatch& watch,uint64_t now,Json sessions,string status="ready",bool loss=false) {
    Json feed={{"now",now},{"sequence",now},{"nas","Lab"},{"sessions",std::move(sessions)},{"status",status},
               {"coverage",{{"interface","lo"},{"scope","all"},{"loss",loss}}}};
    watch.sample(feed,{{"site","Lab"}});
    return feed;
}
static bool contains(const Json& result,string kind) {
    for(const auto& event:result.at("watch").at("events"))if(event.at("kind")==kind)return true;
    return false;
}

int main() {
    SessionWatch watch;
    auto r=fact(0,1000);
    auto first=tick(watch,1000,{r});
    assert(contains(first,"session_seen"));
    auto next=tick(watch,1001,{r});
    assert(next.at("watch").at("events")==first.at("watch").at("events"));
    assert(contains(tick(watch,1060,{r}),"session_expired"));
    assert(contains(tick(watch,1061,{},"feed_stale"),"feed_stale"));
    assert(contains(tick(watch,1062,{r}),"feeds_recovered"));
    auto stolen=fact(0,1063);
    stolen["binding"]="certificate_revoked";
    assert(contains(tick(watch,1063,{stolen}),"certificate_revoked"));
    tick(watch,1064,{},"invalid_signature");
    tick(watch,1065,{},"ready",true);
    auto old=tick(watch,1390,{fact(0,1390)});
    assert(old.at("sessions")[0].at("binding")=="certificate_revoked");
    assert(contains(old,"feeds_recovered") && contains(old,"certificate_revoked"));
    assert(old.at("watch").at("discarded")>0);
    for(const auto& e:old.at("watch").at("events"))assert(e.at("at")==1390u);
    auto renewed=fact(0,1391);
    renewed["start"]=1390u;
    assert(tick(watch,1391,{renewed}).at("sessions")[0].at("binding")=="matched");
    auto moved=renewed;
    moved["segment"]="40";
    assert(contains(tick(watch,1392,{moved}),"session_moved"));
    assert(!contains(tick(watch,1692,{}),"session_moved"));
    assert(tick(watch,1693,{renewed}).at("sessions")[0].at("binding")=="session_moved");

    SessionWatch limited;
    for(unsigned n=0;n<4;++n) {
        auto rows=Json::array();
        for(unsigned j=0;j<128;++j)rows.push_back(fact(128*n+j,2000+n));
        auto stats=tick(limited,2000+n,rows).at("watch");
        assert(!stats.at("capacityReached").get<bool>());
        assert(stats.at("events").size()==32 && stats.at("discarded")>0);
    }
    auto full=tick(limited,2004,{fact(1,2004),fact(512,2004)});
    assert(full.at("watch").at("capacityReached").get<bool>());
    for(const auto& row:full.at("sessions"))assert(row.at("binding")=="watch_capacity");
    assert(tick(limited,2005,{fact(1,2005)}).at("sessions")[0].at("binding")=="watch_capacity");
    std::cout<<"PASS  Deterministic expiry, revocation across gaps, VLAN movement, five-minute retention, 32 events and 512 binding limit\n";
}

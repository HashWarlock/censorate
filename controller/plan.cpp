// Backwards-compatible test planner. Full checks use censorate controllers check.
#include "profile.hpp"
#include <array>
#include <fstream>
#include <iostream>

int main(int argc,char** argv) {
    if (argc!=5) {
        std::cerr<<"Usage: censorate-plan PROFILE VENDOR MODEL SOFTWARE\n";
        return 2;
    }
    try {
        std::ifstream in(argv[1],std::ios::binary);
        std::array<char,controller::maxBytes+1> data;
        in.read(data.data(),data.size());
        controller::check(in.eof() && !in.bad(),"Cannot read a bounded local profile.");
        auto profile=controller::document(std::string(data.data(),in.gcount()),false);
        const controller::Json target={{"subtype","wired-access-switch"},{"vendor",argv[2]},
                                      {"model",argv[3]},{"software",argv[4]}};
        controller::check(profile.at("target")==target,"Device target does not match.");
        controller::check(profile.at("roles").contains("Onboarding") && profile.at("roles").contains("Print only"),
                          "Missing training roles.");
        std::cout<<controller::plan(profile).dump(2)<<'\n';
        return 0;
    } catch (const std::exception& e) {
        std::cerr<<e.what()<<'\n';
        return 1;
    }
}

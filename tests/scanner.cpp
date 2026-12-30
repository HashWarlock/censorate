// Exercise a real scanner without a process, network access or signing key.
#include "scanner.hpp"
#include <iostream>

int main(int argc,char** argv) {
    if(argc!=3)return 2;
    try {
        const provider::Scanner scanner(argv[1]);
        const auto bytes=app::ConfigFile(argv[2]).bytes();
        auto first=scanner.match(bytes);
        auto clean=scanner.match(std::string("clean test image"));
        nac::require(!clean && scanner.match(bytes)==first);
        std::cout<<app::Json{{"engine",scanner.engine()},{"policy",scanner.policy},
                             {"rule",first.value_or("No match")}}.dump()<<'\n';
    } catch(const std::exception& e) {
        std::cerr<<e.what()<<'\n';
        return 1;
    }
}

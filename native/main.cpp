#include "host.hpp"
#include <iostream>

using namespace app;

static constexpr char usage[] =
    "Censorate 0.2 · Linux\n"
    "  censorate ui                      Local packet viewer (default)\n"
    "  censorate interfaces              List local adapters\n"
    "  censorate capture --live DEVICE [--scope FILTER] > packets.pcap\n"
    "  censorate analyze [FILE|-]        FTLC decoder to JSON lines\n"
    "  censorate mcp [--pcap FILE | --live DEVICE [--scope FILTER]]\n"
    "  censorate viewer > Censorate.html Offline viewer with the sample\n"
    "Filters: all, tcp, udp, dns, icmp. Use authorized interfaces only.\n";

int main(int argc, char** argv) {
    try {
        string mode = argc < 2 ? "ui" : argv[1];
        if (mode == "--help" || mode == "-h") { std::cout << usage; return 0; }
        if (geteuid() == 0 || getuid() != geteuid())
            throw Error("Use an ordinary account. Only the capture helper needs cap_net_raw.");
        if (mode == "ui" && argc <= 2) ui();
        else if (mode == "viewer" && argc == 2) std::cout << viewer(false);
        else if (mode == "interfaces" && argc == 2) {
            for (const auto& [name, label] : devices()) std::cout << label << '\n';
        } else if (mode == "analyze" && argc <= 3) {
            execl((bin / "analyze").c_str(), "analyze", argc == 3 ? argv[2] : "-", nullptr);
            throw Error("Missing FTLC analyzer. Build or reinstall Censorate.");
        } else if (mode == "capture" || mode == "mcp") {
            string live, file, scope;
            for (int i = 2; i < argc; i += 2) {
                string flag = argv[i];
                if (i+1 >= argc || !*argv[i+1]) throw Error(usage);
                if (flag == "--live" && live.empty() && file.empty()) live = argv[i+1];
                else if (flag == "--pcap" && mode == "mcp" && file.empty() && live.empty()) file = argv[i+1];
                else if (flag == "--scope" && scope.empty()) scope = argv[i+1];
                else throw Error(usage);
            }
            if (live.empty() && (mode == "capture" || !scope.empty())) throw Error(usage);
            if (scope.empty()) scope = "all";
            filter(scope, 0);
            if (!live.empty() && !devices().contains(live)) throw Error("Use a name from censorate interfaces.");
            if (mode == "capture") {
                execl((bin / "censorate-capture").c_str(), "censorate-capture", live.c_str(), scope.c_str(), "0", nullptr);
                throw Error("Cannot launch censorate-capture. Check the installation and permissions.");
            }
            mcp(file.empty() ? (root / "sample/traffic.pcap").string() : file, live, scope);
        } else throw Error(usage);
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "Censorate: " << e.what() << '\n';
        return 1;
    }
}

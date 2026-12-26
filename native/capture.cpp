// The only Censorate executable that needs device access. Output is classic
// PCAP on stdout. No files, networking services, decoders or child processes.
#include "device.hpp"
#include <pcap/pcap.h>
#include <linux/capability.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <poll.h>
#include <charconv>
#include <cstdio>
#include <cerrno>
#include <csignal>

using namespace app;

static void drop_privileges() {
    __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0};
    __user_cap_data_struct empty[2]{};
    if (syscall(SYS_capset, &header, empty) || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
        throw std::runtime_error("Cannot relinquish capture privileges.");
}

static int run(const string& name, string_view scope, string_view port_text) {
    unsigned port = 0;
    auto parsed = std::from_chars(port_text.begin(), port_text.end(), port);
    if (parsed.ec != std::errc{} || parsed.ptr != port_text.end() || port > 65535)
        throw std::runtime_error("Invalid viewer port.");
    const string expression = filter(scope, port);
    if (!devices().contains(name)) throw std::runtime_error("Choose a listed local interface.");
    if (isatty(STDOUT_FILENO)) throw std::runtime_error("Redirect PCAP output to a file or pipe.");
    char error[PCAP_ERRBUF_SIZE]{};
    using Handle = std::unique_ptr<pcap_t, decltype(&pcap_close)>;
#ifdef CENSORATE_CAPTURE_TEST
    // A separately compiled test executable reads a fixed fixture or FIFO.
    // The production binary has no file input mode.
    drop_privileges();
    Handle source(pcap_open_offline("lab.pcap", error), pcap_close);
    if (!source) throw std::runtime_error(error);
#else
    Handle source(pcap_create(name.c_str(), error), pcap_close);
    if (!source) throw std::runtime_error(error);
    if (pcap_set_snaplen(source.get(), 65535) || pcap_set_promisc(source.get(), 0) ||
        pcap_set_timeout(source.get(), 50) || pcap_set_immediate_mode(source.get(), 1))
        throw std::runtime_error("Cannot configure capture.");
    int activated = pcap_activate(source.get());
    drop_privileges();
    if (activated < 0) {
        std::fprintf(stderr, "Censorate capture: %s\n", pcap_geterr(source.get()));
        return activated == PCAP_ERROR_PERM_DENIED ? 3 : 1;
    }
    if (pcap_setnonblock(source.get(), 1, error) < 0) throw std::runtime_error(error);
#endif
    if (!expression.empty()) {
        bpf_program program{};
        if (pcap_compile(source.get(), &program, expression.c_str(), 1, PCAP_NETMASK_UNKNOWN) != 0)
            throw std::runtime_error(pcap_geterr(source.get()));
        int rc = pcap_setfilter(source.get(), &program);
        pcap_freecode(&program);
        if (rc) throw std::runtime_error(pcap_geterr(source.get()));
    }
    std::unique_ptr<pcap_dumper_t, decltype(&pcap_dump_close)> out(
        pcap_dump_fopen(source.get(), stdout), pcap_dump_close);
    if (!out || pcap_dump_flush(out.get())) throw std::runtime_error("Cannot open PCAP output.");
#ifndef CENSORATE_CAPTURE_TEST
    int fd = pcap_get_selectable_fd(source.get());
    if (fd < 0) throw std::runtime_error("This adapter does not support selectable capture.");
    pollfd fds[] = {{fd, POLLIN, 0}, {STDOUT_FILENO, 0, 0}};
#endif
    for (;;) {
#ifdef CENSORATE_CAPTURE_TEST
        constexpr int batch = 1;
#else
        constexpr int batch = 128;
        // An idle interface must also close when the last pipe reader exits.
        if (poll(fds, 2, -1) < 0) {
            if (errno == EINTR) continue;
            throw std::runtime_error("Capture poll failed.");
        }
        if (fds[1].revents) return 0;
        if (fds[0].revents & (POLLERR | POLLHUP | POLLNVAL))
            throw std::runtime_error("Interface disconnected.");
#endif
        int n = pcap_dispatch(source.get(), batch, pcap_dump, reinterpret_cast<u_char*>(out.get()));
        if (n < 0) throw std::runtime_error(pcap_geterr(source.get()));
        if (pcap_dump_flush(out.get()) || std::ferror(stdout)) return 1;
#ifdef CENSORATE_CAPTURE_TEST
        if (!n) return 0;
#endif
    }
}

int main(int argc, char** argv) {
    try {
        if (argc != 4 || geteuid() == 0 || geteuid() != getuid())
            throw std::runtime_error("Run Censorate as an ordinary user. Never install setuid.");
        // The MCP decoder can still hold the output pipe open when its host
        // exits abruptly. Release the interface even on a completely idle link.
        auto parent = getppid();
        std::signal(SIGTERM, SIG_DFL);
        if (prctl(PR_SET_PDEATHSIG, SIGTERM) || getppid() != parent)
            throw std::runtime_error("Cannot monitor capture owner.");
        return run(argv[1], argv[2], argv[3]);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "Censorate capture: %s\n", e.what());
        return 1;
    }
}

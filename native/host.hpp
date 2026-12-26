#pragma once
#include "device.hpp"
#include <nlohmann/json.hpp>
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <vector>
#include <mutex>
#include <csignal>
#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

namespace app {
namespace fs = std::filesystem;
using Json = nlohmann::json;
using Error = std::runtime_error;
using std::vector;
inline const auto bin = fs::read_symlink("/proc/self/exe").parent_path();
inline const auto root = bin.parent_path();
inline const string permission_hint =
    "Capture denied. Check the capture group and cap_net_raw on censorate-capture. Run the viewer as your normal user.";

inline string asset(const char* name) {
    std::ifstream input(root / name, std::ios::binary);
    if (!input) throw Error(string("Missing Censorate asset: ") + name);
    return {std::istreambuf_iterator<char>(input), {}};
}

// Sibling binaries only, never a shell or PATH. The child inherits stdin from
// a specific descriptor or /dev/null, its stdout pipe, and operator stderr.
class Child {
    pid_t pid = -1;
    std::mutex lock;
    FILE* output = nullptr;
public:
    Child(const char* program, vector<string> args, int input = -1) {
        string path = bin / program;
        vector<char*> argv{path.data()};
        for (auto& arg : args) argv.push_back(arg.data());
        argv.push_back(nullptr);
        int fd[2];
        if (pipe2(fd, O_CLOEXEC)) throw Error("Cannot allocate a stream.");
        posix_spawn_file_actions_t files;
        int rc = posix_spawn_file_actions_init(&files);
        if (!rc) {
            rc = input < 0 ? posix_spawn_file_actions_addopen(&files, 0, "/dev/null", O_RDONLY, 0)
                           : posix_spawn_file_actions_adddup2(&files, input, 0);
            if (!rc) rc = posix_spawn_file_actions_adddup2(&files, fd[1], 1);
            if (!rc) rc = posix_spawn_file_actions_addclosefrom_np(&files, 3);
            if (!rc) rc = posix_spawn(&pid, path.c_str(), &files, nullptr, argv.data(), environ);
            posix_spawn_file_actions_destroy(&files);
        }
        close(fd[1]);
        if (rc || !(output = fdopen(fd[0], "rb"))) {
            close(fd[0]);
            if (!rc) { stop(); wait(); }
            throw Error(string("Cannot run ") + program + ". Check the installation and permissions.");
        }
    }
    Child(const Child&) = delete;
    ~Child() { stop(); wait(); }
    FILE* stream() { return output; }
    void stop() {
        std::lock_guard guard(lock);
        if (pid > 0) kill(pid, SIGTERM);
    }
    // The reader owns the stream until EOF. Cancellation only signals the child.
    int wait() {
        if (output) { fclose(output); output = nullptr; }
        std::lock_guard guard(lock);
        if (pid <= 0) return 0;
        int status;
        pid_t rc;
        do { rc = waitpid(pid, &status, 0); } while (rc < 0 && errno == EINTR);
        pid = -1;
        return rc > 0 && WIFEXITED(status) ? WEXITSTATUS(status) : 1;
    }
};

void ui();
string viewer(bool live);
void mcp(const string& pcap, const string& live, const string& scope);
}

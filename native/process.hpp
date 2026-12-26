#pragma once
#include "device.hpp"
#include <filesystem>
#include <vector>
#include <mutex>
#include <csignal>
#include <fcntl.h>
#ifdef _WIN32
#include <io.h>
#include <process.h>
#else
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#include <crt_externs.h>
#endif
#endif

namespace app {
namespace fs = std::filesystem;
using Error = std::runtime_error;
using std::vector;

inline fs::path executable_folder() {
#ifdef _WIN32
    std::wstring path(32768,L'\0');
    DWORD n=GetModuleFileNameW(nullptr,path.data(),DWORD(path.size()));
    if (!n || n>=path.size()) throw Error("Cannot identify program directory.");
    path.resize(n);
    return fs::path(path).parent_path();
#elif defined(__APPLE__)
    uint32_t length=0;
    _NSGetExecutablePath(nullptr,&length);
    string path(length,'\0');
    if (_NSGetExecutablePath(path.data(),&length)) throw Error("Cannot identify program directory.");
    return fs::canonical(path.c_str()).parent_path();
#else
    return fs::read_symlink("/proc/self/exe").parent_path();
#endif
}
inline const auto bin=executable_folder();
inline const auto root=bin.parent_path();

struct Pipe {
    int ends[2]{-1,-1};
    Pipe() {
#ifdef _WIN32
        int rc=_pipe(ends,65536,_O_BINARY|_O_NOINHERIT);
#elif defined(__APPLE__)
        int rc=pipe(ends);
#else
        int rc=pipe2(ends,O_CLOEXEC);
#endif
        if (rc) throw Error("Cannot allocate a stream.");
    }
    FILE* reader() {
        FILE* input=fdopen(ends[0],"rb");
        if (!input) throw Error("Cannot open a stream.");
        ends[0]=-1;
        return input;
    }
    Pipe(const Pipe&)=delete;
    ~Pipe() { for (int fd:ends) if (fd>=0) close(fd); }
};

#ifdef _WIN32
inline fs::path utf8_path(string_view text) {
    auto bytes=reinterpret_cast<const char8_t*>(text.data());
    return fs::path(std::u8string(bytes,bytes+text.size()));
}

struct Handle {
    HANDLE value=nullptr;
    Handle()=default;
    Handle(const Handle&)=delete;
    ~Handle() { if (value && value!=INVALID_HANDLE_VALUE) CloseHandle(value); }
    HANDLE inherit(int fd) {
        HANDLE self=GetCurrentProcess();
        if (!DuplicateHandle(self,reinterpret_cast<HANDLE>(_get_osfhandle(fd)),self,&value,0,TRUE,DUPLICATE_SAME_ACCESS))
            throw Error("Cannot duplicate stream handle.");
        return value;
    }
};
#endif

// Only sibling binaries and validated adapter names or fixed arguments.
// No PATH lookup, shell, user-supplied executable or inherited HTTP sockets.
class Process {
    std::mutex lock;
#ifdef _WIN32
    Handle process, job;
    std::unique_ptr<Pipe> control;
#else
    pid_t pid=-1;
#endif
public:
    Process(const char* program, vector<string> args, int in, int out, int err) {
#ifdef _WIN32
        auto path=bin/(string(program)+".exe");
        std::wstring command=L"\""+path.wstring()+L"\"";
        for (const auto& arg:args) {
            if (arg.find_first_of("\" \t\r\n")!=string::npos) throw Error("Invalid child argument.");
            command+=L" "+std::wstring(arg.begin(),arg.end());
        }
        // Closing this pipe lets an idle Npcap child flush its final counters.
        if (string_view(program)=="censorate-capture") {
            control=std::make_unique<Pipe>();
            in=control->ends[0];
        }
        Handle input, output, errors;
        if (in<0) {
            SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};
            input.value=CreateFileW(L"NUL",GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,&sa,OPEN_EXISTING,0,nullptr);
        } else input.inherit(in);
        HANDLE handles[]{input.value,output.inherit(out),errors.inherit(err)};
        STARTUPINFOEXW startup{};
        startup.StartupInfo.cb=sizeof(startup);
        startup.StartupInfo.dwFlags=STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput=handles[0];
        startup.StartupInfo.hStdOutput=handles[1];
        startup.StartupInfo.hStdError=handles[2];
        SIZE_T size=0;
        InitializeProcThreadAttributeList(nullptr,1,0,&size);
        vector<unsigned char> buffer(size);
        startup.lpAttributeList=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(buffer.data());
        if (!InitializeProcThreadAttributeList(startup.lpAttributeList,1,0,&size))
            throw Error("Cannot restrict inherited handles.");
        PROCESS_INFORMATION info{};
        bool ok=UpdateProcThreadAttribute(startup.lpAttributeList,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                   handles,sizeof(handles),nullptr,nullptr) &&
            CreateProcessW(path.c_str(),command.data(),nullptr,nullptr,TRUE,
                EXTENDED_STARTUPINFO_PRESENT|CREATE_SUSPENDED,nullptr,nullptr,&startup.StartupInfo,&info);
        DeleteProcThreadAttributeList(startup.lpAttributeList);
        if (!ok) throw Error(string("Cannot run ")+program+". Check the installation.");
        process.value=info.hProcess;
        Handle thread;
        thread.value=info.hThread;
        job.value=CreateJobObjectW(nullptr,nullptr);
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (!job.value || !SetInformationJobObject(job.value,JobObjectExtendedLimitInformation,&limits,sizeof limits) ||
            !AssignProcessToJobObject(job.value,process.value) || ResumeThread(thread.value)==DWORD(-1)) {
            TerminateProcess(process.value,1);
            throw Error("Cannot monitor the child process.");
        }
#else
        string path=bin/program;
        vector<char*> argv{path.data()};
        for (auto& arg:args) argv.push_back(arg.data());
        argv.push_back(nullptr);
        posix_spawn_file_actions_t files;
        int rc=posix_spawn_file_actions_init(&files);
        if (!rc) {
            rc=in<0?posix_spawn_file_actions_addopen(&files,0,"/dev/null",O_RDONLY,0)
                   :posix_spawn_file_actions_adddup2(&files,in,0);
            if (!rc) rc=posix_spawn_file_actions_adddup2(&files,out,1);
            if (!rc) rc=posix_spawn_file_actions_adddup2(&files,err,2);
#ifdef __APPLE__
            posix_spawnattr_t attr;
            if (!rc && !(rc=posix_spawnattr_init(&attr))) {
                rc=posix_spawnattr_setflags(&attr,POSIX_SPAWN_CLOEXEC_DEFAULT);
                if (!rc) rc=posix_spawn(&pid,path.c_str(),&files,&attr,argv.data(),*_NSGetEnviron());
                posix_spawnattr_destroy(&attr);
            }
#else
            if (!rc) rc=posix_spawn_file_actions_addclosefrom_np(&files,3);
            if (!rc) rc=posix_spawn(&pid,path.c_str(),&files,nullptr,argv.data(),environ);
#endif
            posix_spawn_file_actions_destroy(&files);
        }
        if (rc) throw Error(string("Cannot run ")+program+". Check the installation and permissions.");
#endif
    }
    ~Process() { stop(); wait(); }
    void stop() {
        std::lock_guard guard(lock);
#ifdef _WIN32
        if (control) control.reset();
        else if (process.value) TerminateProcess(process.value,1);
#else
        if (pid>0) kill(pid,SIGTERM);
#endif
    }
    int wait() {
#ifdef _WIN32
        if (!process.value) return 0;
        WaitForSingleObject(process.value,INFINITE);
        std::lock_guard guard(lock);
        DWORD status=1;
        GetExitCodeProcess(process.value,&status);
        CloseHandle(process.value);
        process.value=nullptr;
        return int(status);
#else
        std::lock_guard guard(lock);
        if (pid<=0) return 0;
        int status;
        pid_t rc;
        do {rc=waitpid(pid,&status,0);} while (rc<0 && errno==EINTR);
        pid=-1;
        return rc>0 && WIFEXITED(status)?WEXITSTATUS(status):1;
#endif
    }
};
}

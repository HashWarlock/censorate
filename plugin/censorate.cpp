// FTLC native provider. The same generator runs standalone for portable builds.
#include <string>
#include <string_view>
#include <vector>
#ifdef CENSORATE_TOOL
#include <cstdio>
#else
#include "plugin/plugin.h"
#endif

namespace CensoratePlugin {
using std::string;
using std::string_view;
struct Token { string_view text; unsigned at; };

static bool name_ok(string_view text) {
    if (text.empty() || text.size() > 48) return false;
    for (unsigned i = 0; i < text.size(); ++i) {
        char c = text[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) continue;
        if (!i || (c != '_' && (c < '0' || c > '9'))) return false;
    }
    return true;
}

static int decimal(string_view text) {
    if (text.empty() || text.size() > 5) return -1;
    int n = 0;
    for (char c : text) {
        if (c < '0' || c > '9') return -1;
        n = n * 10 + (c - '0');
    }
    return n;
}

// No global mutable state. Validate every token before emitting a declaration.
template<class Output>
static void generate(string_view source, Output& out) {
    if (source.size() > 65536) return out.error(0, "layout exceeds 64 KiB");
    std::vector<string_view> names;
    unsigned pos = 0;
    while (pos < source.size()) {
        std::vector<Token> words;
        while (pos < source.size() && source[pos] != '\n') {
            if (source[pos] == '#') {
                while (pos < source.size() && source[pos] != '\n') ++pos;
                break;
            }
            if (source[pos] == ' ' || source[pos] == '\r' || source[pos] == '\t') { ++pos; continue; }
            unsigned start = pos;
            while (pos < source.size() && source[pos] != '#' && source[pos] != ' ' &&
                   source[pos] != '\r' && source[pos] != '\t' && source[pos] != '\n') ++pos;
            words.push_back({source.substr(start,pos-start),start});
        }
        ++pos;
        if (words.empty()) continue;
        Token header = words[0];
        if (words.size() < 5 || (words.size()-2)%3 != 0 || words.size() > 194)
            return out.error(header.at, "expected Header size and 1 to 64 field offset width triples");
        if (!name_ok(header.text)) return out.error(header.at, "invalid packet header name");
        for (auto prior : names)
            if (header.text == prior) return out.error(header.at, "duplicate packet header");
        names.push_back(header.text);
        int size = decimal(words[1].text);
        if (size < 1 || size > 65535) return out.error(words[1].at, "invalid header size");
        string tag = "Wire" + string(header.text);
#ifdef CENSORATE_TOOL
        string code = "struct " + tag + "{";
#else
        // Enforce contiguous decoded integers, independent of the on-wire offsets.
        string code = "struct [[layout::tight]] " + tag + "{";
#endif
        string body = "static bool read(std::string_view b," + tag +
                      "& v){if(b.size()<" + std::to_string(size) + ")return false;";
        for (unsigned i = 2; i < words.size(); i += 3) {
            Token field = words[i];
            if (!name_ok(field.text)) return out.error(field.at, "invalid packet field name");
            for (unsigned j = 2; j < i; j += 3)
                if (field.text == words[j].text) return out.error(field.at, "duplicate packet field");
            int offset = decimal(words[i+1].text), width = decimal(words[i+2].text);
            if (width != 1 && width != 2 && width != 4)
                return out.error(words[i+2].at, "field width must be 1, 2 or 4 bytes");
            if (offset < 0 || offset+width > size)
                return out.error(words[i+1].at, "field exceeds header size");
            string member = "f_" + string(field.text);
            code += "unsigned " + member + ";";
            body += "v." + member + "=";
            for (int k=0; k<width; ++k) {
                if (k) body += "|";
                body += "((unsigned)(unsigned char)b[" + std::to_string(offset+k)
                      + "]<<" + std::to_string(8*(width-k-1)) + ")";
            }
            body += ";";
        }
        out.code(code + body + "return true;}};\n", header.at);
    }
    if (names.empty()) out.error(0, "empty packet layout");
}
}

#ifndef CENSORATE_TOOL
namespace CensoratePlugin {
static void provide(const Ftl::Plugin::FileIn& input, Ftl::Plugin::Out& out) {
    generate(input.bytes, out);
}
}
FTLC_PLUGIN({.name="censorate", .providers={".censorate"}, .provide=CensoratePlugin::provide,
             .support_headers={"string_view"}});
#else
// Portable reference path for machines that cannot build the FTLC compiler.
struct Writer {
    bool failed = false;
    void code(std::string_view s, unsigned) { std::fwrite(s.data(), 1, s.size(), stdout); }
    void error(unsigned at, const char* s) {
        std::fprintf(stderr, "layout byte %u: %s\n", at, s);
        failed = true;
    }
};
int main() {
    std::string text;
    for (int c; (c=std::getchar()) != EOF && text.size() <= 65536;) text += char(c);
    Writer out;
    CensoratePlugin::generate(text, out);
    return out.failed || std::ferror(stdin) || std::ferror(stdout);
}
#endif

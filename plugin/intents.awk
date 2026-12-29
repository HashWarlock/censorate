# Portable comparison only. The FTLC build uses its own CSV loader.
# Parse four strings on one physical line. Never emit raw input as C++.
function fail() {
    print "Invalid intents.csv record at line " NR > "/dev/stderr"
    failed = 1
    exit 1
}
{ sub(/\r$/, "") }
NR == 1 {
    if ($0 != "op,title,meaning,confidence") fail()
    next
}
{
    rest = $0 ","
    for (i = 1; i <= 4; i++) {
        if (!match(rest, /^("([^"]|"")*"|[^",]*),/)) fail()
        value = substr(rest, 1, RLENGTH - 1)
        rest = substr(rest, RLENGTH + 1)
        if (value ~ /^"/) {
            value = substr(value, 2, length(value) - 2)
            gsub(/""/, "\"", value)
        }
        if (!length(value) || value ~ /[[:cntrl:]]/) fail()
        gsub(/\\/, "\\\\", value)
        gsub(/"/, "\\\"", value)
        cell[i] = "\"" value "\""
    }
    if (length(rest)) fail()
    print "{" cell[1] "," cell[2] "," cell[3] "," cell[4] "},"
}
END { if (!failed && NR < 2) fail() }

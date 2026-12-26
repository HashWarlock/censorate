FTLC_DIR ?= ../ftlc
CXX ?= g++
FLAGS = -std=c++23 -O3 -Wall -Wextra
PLUGIN = plugin/build.sh plugin/ftlc.rev plugin/censorate.cpp plugin/ftlc_plugins.inc
SOURCES = analyzer.cpp censorate.hpp wire.censorate intents.csv
HASHSTACK ?= hashstack

.PHONY: all compiler portable wasm viewer demo test catalog
.DELETE_ON_ERROR:
all: build/analyze
compiler: build/ftlc-censorate
build:
	mkdir -p build
build/ftlc-censorate: $(PLUGIN) | build
	sh plugin/build.sh "$(FTLC_DIR)" native
build/ftlc-censorate-wasm: $(PLUGIN) build/ftlc-censorate | build
	sh plugin/build.sh "$(FTLC_DIR)" wasm
build/analyze: $(SOURCES) build/ftlc-censorate
	build/ftlc-censorate $(FLAGS) analyzer.cpp -o $@
build/intents.inc: intents.csv | build
	python3 -c 'import csv,json; [print("{"+",".join(map(json.dumps,row.values()))+"},") for row in csv.DictReader(open("intents.csv"))]' > $@
build/wire.inc: plugin/censorate.cpp wire.censorate | build
	$(CXX) -std=c++23 -DCENSORATE_TOOL plugin/censorate.cpp -o build/layout
	build/layout < wire.censorate > $@
portable: build/portable
build/portable: $(SOURCES) build/intents.inc build/wire.inc
	$(CXX) $(FLAGS) -DCENSORATE_PORTABLE analyzer.cpp -o $@
demo: build/analyze
	python3 lab/run.py
test: build/analyze build/portable
	python3 lab/test.py
	python3 tests/plugin.py
	python3 -m unittest discover -s tests
wasm: build/ftlc-censorate-wasm
	build/ftlc-censorate-wasm -std=c++23 -O2 -Wl,--max-memory=268435456 analyzer.cpp -o viewer/analyze.wasm
viewer:
	python3 viewer/build.py
catalog:
	$(HASHSTACK) check --root .

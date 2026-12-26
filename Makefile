FTLC ?= ftlc-plugins
CXX ?= g++
FLAGS = -std=c++23 -O3 -Wall -Wextra
.PHONY: all portable demo test
all: build/analyze
build:
	mkdir -p build
build/analyze: analyzer.cpp intents.csv | build
	$(FTLC) $(FLAGS) -DFTLC_CSV analyzer.cpp -o $@
build/intents.inc: intents.csv | build
	python3 -c 'import csv,json; [print("{"+",".join(map(json.dumps,row.values()))+"},") for row in csv.DictReader(open("intents.csv"))]' > $@
portable: build/portable
build/portable: analyzer.cpp build/intents.inc
	$(CXX) $(FLAGS) analyzer.cpp -o $@
demo: build/analyze
	python3 lab/run.py
test: build/analyze build/portable
	python3 lab/test.py

FTLC_WASM ?= ftlc-browser
.PHONY: viewer wasm
wasm:
	$(FTLC_WASM) -std=c++23 -O2 -DFTLC_CSV -Wl,--max-memory=268435456 analyzer.cpp -o viewer/analyze.wasm
viewer:
	python3 viewer/build.py

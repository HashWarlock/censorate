FTLC_DIR ?= ../ftlc
CXX ?= g++
FLAGS = -std=c++23 -O3 -Wall -Wextra
PLUGIN = plugin/build.sh plugin/ftlc.rev plugin/censorate.cpp plugin/ftlc_plugins.inc
SOURCES = analyzer.cpp censorate.hpp wire.censorate intents.csv
HASHSTACK ?= hashstack

.PHONY: all compiler portable wasm viewer demo test catalog catalog-test design-review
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
	build/ftlc-censorate $(FLAGS) $(if $(filter Linux,$(shell uname -s)),-pie) analyzer.cpp -o $@
build/intents.inc: intents.csv plugin/intents.awk | build
	LC_ALL=C awk -f plugin/intents.awk $< > $@
build/wire.inc: plugin/censorate.cpp wire.censorate | build
	$(CXX) -std=c++23 -DCENSORATE_TOOL plugin/censorate.cpp -o build/layout
	build/layout < wire.censorate > $@
portable: build/portable
build/portable: $(SOURCES) build/intents.inc build/wire.inc
	$(CXX) $(FLAGS) -DCENSORATE_PORTABLE analyzer.cpp -o $@
demo: build/analyze
	python3 lab/run.py
test: build/analyze build/portable build/censorate build/censorate-plan build/recovery-worker services-test
	python3 lab/test.py
	python3 tests/plugin.py
	python3 -m unittest discover -s tests
NAC_INCLUDE ?= /usr/include
wasm: build/ftlc-censorate-wasm
	build/ftlc-censorate-wasm -std=c++23 -O2 -I$(NAC_INCLUDE) -Wl,--max-memory=134217728 native/nac_worker.cpp -o viewer/nac.wasm
	build/ftlc-censorate-wasm -std=c++23 -O2 -Wl,--max-memory=268435456 analyzer.cpp -o viewer/analyze.wasm
viewer: build/censorate $(filter wasm,$(MAKECMDGOALS))
	build/censorate viewer > Censorate.html
catalog:
	"$(HASHSTACK)" check --root .
catalog-test: catalog
	HASHSTACK="$(HASHSTACK)" node tests/catalog.mjs
	HASHSTACK="$(HASHSTACK)" node tests/review.mjs
design-review: catalog
	HASHSTACK="$(HASHSTACK)" node tools/review.mjs --graph --changed

# Linux host and isolated capture helper. The decoder still uses the pinned
# FTLC provider. No Python or Wireshark executable participates in this build.
NATIVE_FLAGS = -std=c++23 -O2 -Wall -Wextra -pthread
HOST_FILES = native/host.hpp native/device.hpp native/process.hpp
SESSION_FILES = native/inventory.hpp native/watch.hpp native/readback.hpp native/signed_feed.hpp native/radius.hpp native/review.hpp native/registry.hpp native/nac.hpp
.PHONY: native native-test native-live nac-test endpoint-test dist-native
native: build/censorate build/censorate-capture $(if $(filter Linux,$(shell uname -s)),build/censorate-export)
build/censorate-export: native/export.cpp native/publication.hpp native/signer.hpp native/signed_feed.hpp native/registry.hpp native/nac.hpp native/digest.hpp controller/profile.hpp $(HOST_FILES) | build
	$(CXX) $(CPPFLAGS) $(NATIVE_FLAGS) $(LDFLAGS) -static-libstdc++ -static-libgcc $< -lcrypto -o $@
build/deps/httplib.h: native/http.sh | build
	sh native/http.sh
build/main.o: native/main.cpp native/doctor.hpp $(HOST_FILES) | build
	$(CXX) $(CPPFLAGS) $(NATIVE_FLAGS) -c $< -o $@
build/ui.o: native/ui.cpp $(HOST_FILES) $(SESSION_FILES) build/deps/httplib.h | build
	$(CXX) $(CPPFLAGS) $(NATIVE_FLAGS) -isystem build/deps -c $< -o $@
build/mcp.o: native/mcp.cpp native/endpoint_source.hpp native/telemetry.hpp native/admission.hpp $(HOST_FILES) $(SESSION_FILES) native/graph.hpp native/failures.hpp native/incidents.hpp native/snapshot.hpp native/timeline.hpp | build
	$(CXX) $(CPPFLAGS) $(NATIVE_FLAGS) -c $< -o $@
build/controllers.o: native/controllers.cpp native/registry.hpp native/nac.hpp controller/profile.hpp controller/recovery.hpp controller/services.hpp native/segmentation.hpp native/digest.hpp $(HOST_FILES) | build
	$(CXX) $(CPPFLAGS) $(NATIVE_FLAGS) -c $< -o $@
build/censorate: build/main.o build/ui.o build/mcp.o build/controllers.o | build/analyze
	$(CXX) $(LDFLAGS) -pthread -static-libstdc++ -static-libgcc $^ -o $@ $(if $(filter Linux,$(shell uname -s)),-lcrypto)
build/censorate-capture: native/capture.cpp native/device.hpp native/pcap_api.hpp | build
	$(CXX) $(CPPFLAGS) $(NATIVE_FLAGS) $(LDFLAGS) $< -lpcap -o $@
build/capture-fixture: native/capture.cpp native/device.hpp native/pcap_api.hpp | build
	$(CXX) $(CPPFLAGS) $(NATIVE_FLAGS) $(LDFLAGS) -DCENSORATE_CAPTURE_TEST $< -lpcap -o $@
native-test: native build/capture-fixture build/censorate-plan build/recovery-worker
	python3 -m unittest discover -s tests
	python3 tests/native.py
endpoint-test: viewer build/capture-fixture
	node tests/telemetry.mjs
nac-test: viewer build/capture-fixture
	python3 tests/profile_browser.py
	python3 -m unittest discover -s tests -p test_nac.py
	python3 tests/nac_browser.py
	python3 tests/radius_live.py
	python3 tests/admission_browser.py
native-live: native build/capture-fixture
	python3 tests/native.py --fresh
dist-native: native
	sh native/package.sh
.PHONY: dist-deb native-install-test
dist-deb: native
	sh native/package.sh deb
native-install-test: dist-deb dist-native
	python3 tests/install.py
.PHONY: native-deb-device
native-deb-device: dist-deb dist-native build/net-peer
	python3 tests/install.py --device

CROSS_TARGETS = x64-windows a64-macos a64-linux
$(addprefix build/ftlc-censorate-,$(CROSS_TARGETS)): build/ftlc-censorate-%: $(PLUGIN) build/ftlc-censorate | build
	sh plugin/build.sh "$(FTLC_DIR)" "$*"

# Experimental Linux/ARM64 decoder only. No live-device helper is cross-built.
QEMU_AARCH64 ?= qemu-aarch64
.PHONY: decoder-arm64 check-arm64
decoder-arm64: build/a64-linux/analyze
build/a64-linux/analyze: $(SOURCES) build/ftlc-censorate-a64-linux
	mkdir -p $(@D)
	build/ftlc-censorate-a64-linux $(FLAGS) -pie analyzer.cpp -o $@
check-arm64: decoder-arm64 build/analyze
	$(QEMU_AARCH64) -cpu cortex-a53 build/a64-linux/analyze sample/traffic.pcap > build/a64-linux/traffic.jsonl
	cmp sample/events.jsonl build/a64-linux/traffic.jsonl
	$(QEMU_AARCH64) -cpu cortex-a72 build/a64-linux/analyze sample/streams.pcap > build/a64-linux/streams.jsonl
	build/analyze sample/streams.pcap > build/streams-native.jsonl
	cmp build/streams-native.jsonl build/a64-linux/streams.jsonl

.PHONY: cross-windows cross-macos
cross-windows: build/ftlc-censorate-x64-windows build/deps/httplib.h
	sh native/cross.sh x64-windows
cross-macos: build/ftlc-censorate-a64-macos build/deps/httplib.h
	sh native/cross.sh a64-macos
.PHONY: dist-windows dist-macos
dist-windows: cross-windows
	sh native/package.sh x64-windows
dist-macos: cross-macos
	sh native/package.sh a64-macos

.PHONY: controller-plan controller-test controller-lab admission-wire recovery-lab recovery-test
build/recovery-worker: lab/recovery_worker.cpp lab/journal.hpp controller/recovery.hpp native/nac.hpp native/digest.hpp $(HOST_FILES) | build
	$(CXX) $(CPPFLAGS) $(NATIVE_FLAGS) $(LDFLAGS) $< -lcrypto -o $@
recovery-test: build/recovery-worker build/censorate
	python3 -m unittest discover -s tests -p test_recovery.py
recovery-lab: build/recovery-worker build/censorate build/analyze
	sh lab/build.sh "$(LWIP_DIR)"
	sh lab/controller.sh recovery
controller-test: viewer build/censorate-plan
	python3 -m unittest discover -s tests -p test_controller.py
	python3 tests/profile_browser.py
.PHONY: pilot-test pilot-lab watch-test
build/watch-test: tests/watch.cpp native/watch.hpp native/review.hpp native/nac.hpp $(HOST_FILES) | build
	$(CXX) $(CPPFLAGS) $(NATIVE_FLAGS) $< -o $@
watch-test: build/watch-test
	build/watch-test
pilot-test: watch-test build/censorate build/capture-fixture build/censorate-export
	node tests/pilot.mjs --browser
pilot-lab: watch-test controller-lab build/capture-fixture build/censorate-export
	node tests/pilot.mjs --lab --browser
controller-plan: build/censorate-plan
build/censorate-plan: controller/plan.cpp controller/profile.hpp | build
	$(CXX) $(CPPFLAGS) $(NATIVE_FLAGS) $< -o $@
controller-lab: build/analyze build/admission-driver build/censorate
	sh lab/build.sh "$(LWIP_DIR)"
	sh lab/controller.sh
LWIP_DIR ?= ../lwip
build/admission-driver: lab/admission_driver.cpp native/admission.hpp native/review.hpp native/nac.hpp | build
	$(CXX) $(CPPFLAGS) $(NATIVE_FLAGS) $< -o $@
admission-wire: build/analyze build/admission-driver
	sh lab/build.sh "$(LWIP_DIR)"
	python3 lab/admission.py

.PHONY: native-benchmark
native-benchmark: native build/capture-fixture
	python3 tests/profile.py

# Live Linux device tests use two disposable, isolated Docker containers.
build/net-peer: tests/net_peer.cpp | build
	$(CXX) $(NATIVE_FLAGS) -static $< -o $@
.PHONY: native-device
native-device: dist-native build/net-peer
	python3 tests/device.py
.PHONY: native-soak
SECONDS_PER_TRIAL ?= 5
.PHONY: native-latency native-rebuild
build/ui-poll: tests/ui_poll.cpp build/deps/httplib.h | build
	$(CXX) $(CPPFLAGS) $(NATIVE_FLAGS) -isystem build/deps $< -o $@
native-latency: dist-native build/net-peer build/ui-poll
	python3 tests/latency.py --seconds 30
native-rebuild: | build
	FTLC_DIR="$(FTLC_DIR)" sh tests/rebuild.sh
native-soak: dist-native build/net-peer
	python3 tests/soak.py --seconds $(SECONDS_PER_TRIAL)

.PHONY: native-retention
native-retention: dist-native build/net-peer build/ui-poll
	python3 tests/retention.py --seconds $(SECONDS_PER_TRIAL)

.PHONY: native-incidents
native-incidents: dist-native build/net-peer build/ui-poll
	python3 tests/incidents.py --record

.PHONY: segmentation-lab segmentation-test services-test
SERVICE_HEADERS = controller/services.hpp controller/recovery.hpp native/nac.hpp
build/services-test: tests/services.cpp $(SERVICE_HEADERS) | build
	$(CXX) $(CPPFLAGS) $(NATIVE_FLAGS) $< -o $@
services-test: build/services-test
	build/services-test
build/services: lab/services.cpp native/signer.hpp lab/managed/port.hpp lab/transition.hpp lab/ethernet.hpp native/segmentation.hpp native/digest.hpp $(SERVICE_HEADERS) $(HOST_FILES) | build
	$(CXX) $(CPPFLAGS) $(NATIVE_FLAGS) $(LDFLAGS) $< -ldl -lcrypto -o $@
segmentation-lab segmentation-test: build/services build/recovery-worker build/censorate build/analyze
	sh lab/build.sh "$(LWIP_DIR)"
	sh lab/controller.sh segmentation $(if $(filter segmentation-test,$@),--test)

REMEDIATION_HEADERS = native/remediation.hpp native/endpoint_source.hpp native/telemetry.hpp native/digest.hpp native/signed_feed.hpp native/registry.hpp native/nac.hpp $(HOST_FILES)
.PHONY: approval-test approval-lab approval-demo approval-check
build/lab-adapter: lab/adapter.cpp lab/remediation.hpp $(REMEDIATION_HEADERS) lab/journal.hpp controller/approval.hpp controller/profile.hpp native/segmentation.hpp native/digest.hpp native/registry.hpp native/signed_feed.hpp $(SERVICE_HEADERS) $(HOST_FILES) | build
	$(CXX) $(CPPFLAGS) $(NATIVE_FLAGS) $(LDFLAGS) $< -lcrypto -o $@
approval-test: build/lab-adapter build/analyze
	node tests/approval.mjs
approval-lab approval-demo approval-check: approval-test build/services build/censorate
	sh lab/build.sh "$(LWIP_DIR)"
	sh lab/controller.sh approval $(if $(filter approval-demo,$@),--interactive) $(if $(filter approval-check,$@),--browser)

.PHONY: smoke dist-demo
dist-demo: viewer
	sh lab/package-demo.sh
smoke: build/analyze build/portable
	build/analyze sample/traffic.pcap > build/smoke-ftlc.jsonl
	build/portable sample/traffic.pcap > build/smoke-portable.jsonl
	cmp sample/events.jsonl build/smoke-ftlc.jsonl
	cmp sample/events.jsonl build/smoke-portable.jsonl

# Source-only compatibility checks. No driver loading or device access.
.PHONY: remediation-provider remediation-test remediation-lab remediation-clamav-lab
build/censorate-remediation: adapters/remediation/main.cpp $(REMEDIATION_HEADERS) | build
	$(CXX) $(CPPFLAGS) $(NATIVE_FLAGS) $(LDFLAGS) $< -lcrypto -o $@
remediation-provider: build/censorate-remediation
remediation-test: remediation-provider build/censorate-adapters
	node tests/remediation.mjs
remediation-lab: private SELECTION = yara --remediation
remediation-clamav-lab: private SELECTION = clamav --remediation
remediation-lab remediation-clamav-lab: readback-provider identity-provider build/guest-radius viewer
remediation-lab: build/managed-agent-yara yara-provider
remediation-clamav-lab: build/managed-agent-clamav clamav-provider

.PHONY: inventory-provider inventory-test inventory-lab inventory-demo
build/censorate-inventory: adapters/inventory/main.cpp native/inventory.hpp native/publication.hpp native/signer.hpp native/signed_feed.hpp native/registry.hpp native/nac.hpp $(HOST_FILES) | build
	$(CXX) $(CPPFLAGS) $(NATIVE_FLAGS) $(LDFLAGS) $< -lcrypto -o $@
inventory-provider: build/censorate-inventory
inventory-test: inventory-provider native build/censorate-adapters build/capture-fixture
	node tests/inventory.mjs
inventory-demo: inventory-provider native
	node lab/inventory.mjs --demo
inventory-lab: inventory-provider native build/censorate-adapters
	node lab/inventory.mjs "$(RUN)"

.PHONY: readback-provider readback-test readback-lab
build/censorate-readback: adapters/readback/main.cpp native/publication.hpp native/signer.hpp native/signed_feed.hpp native/registry.hpp native/nac.hpp native/digest.hpp controller/profile.hpp $(HOST_FILES) | build
	$(CXX) $(CPPFLAGS) $(NATIVE_FLAGS) $(LDFLAGS) $< -lcrypto -o $@
readback-provider: build/censorate-readback
readback-test: readback-provider build/censorate-export build/censorate-adapters build/censorate build/capture-fixture build/analyze
	node tests/readback.mjs
	node tests/pilot.mjs --readback
readback-lab: private SELECTION = yara --readback
readback-lab: readback-provider identity-provider build/guest-radius build/managed-agent-yara yara-provider

.PHONY: identity-provider identity-test identity-lab adapters adapter-test adapter-conformance
build/censorate-identity: adapters/identity/main.cpp native/publication.hpp native/signer.hpp native/signed_feed.hpp native/registry.hpp native/nac.hpp $(HOST_FILES) | build
	$(CXX) $(CPPFLAGS) $(NATIVE_FLAGS) $(LDFLAGS) $< -lcrypto -o $@
identity-provider: build/censorate-identity
build/guest-radius: lab/identity/relay.cpp | build
	$(CXX) -std=c++23 -O2 -Wall -Wextra $< -o $@
identity-lab: private SELECTION = yara --identity
identity-lab: identity-provider build/guest-radius build/managed-agent-yara yara-provider
identity-test: identity-provider build/censorate-export build/censorate-adapters build/censorate build/capture-fixture build/analyze
	node tests/identity.mjs
	node tests/pilot.mjs --identity
build/censorate-adapters: adapters/catalog.cpp controller/profile.hpp native/digest.hpp native/registry.hpp native/nac.hpp $(HOST_FILES) | build
	$(CXX) $(CPPFLAGS) $(NATIVE_FLAGS) $(LDFLAGS) $< -lcrypto -o $@
adapters: build/censorate-adapters
	build/censorate-adapters check
adapter-test: build/censorate-adapters build/censorate build/censorate-export build/censorate-inventory
	node tests/adapters.mjs
adapter-conformance: adapter-test remediation-test inventory-test identity-test readback-test provider-test wazuh-test endpoint-test pilot-test controller-test approval-test

# Optional exporters and isolated Linux guests. Link exactly one engine into
# each producer. The packet reviewer has no dependency on either scanner.
PROVIDER_ROOT ?= $(CURDIR)/build/provider/root
CLAM_PREFIX ?= $(if $(wildcard $(PROVIDER_ROOT)/usr/include/clamav.h),$(PROVIDER_ROOT)/usr,/usr)
YARA_PREFIX ?= $(if $(wildcard $(PROVIDER_ROOT)/usr/include/yara.h),$(PROVIDER_ROOT)/usr,/usr)
EVIDENCE_SOURCES = providers/evidence.hpp native/signer.hpp native/endpoint_source.hpp native/telemetry.hpp native/digest.hpp native/registry.hpp native/nac.hpp $(HOST_FILES)
PROVIDER_SOURCES = providers/collector.hpp providers/observer.hpp $(EVIDENCE_SOURCES)
PROVIDERS = clamav yara
EXPORTERS = $(addprefix build/censorate-,$(PROVIDERS))
AGENTS = $(addprefix build/managed-agent-,$(PROVIDERS))
SCANNER_TESTS = $(addprefix build/scanner-test-,$(PROVIDERS))
build/censorate-clamav build/managed-agent-clamav build/scanner-test-clamav: private PREFIX = $(CLAM_PREFIX)
build/censorate-yara build/managed-agent-yara build/scanner-test-yara: private PREFIX = $(YARA_PREFIX)
SCANNER_LIB = $(PREFIX)/lib/x86_64-linux-gnu
SCANNER_FLAGS = -Iproviders/$* -I$(PREFIX)/include -L$(SCANNER_LIB) -Wl,-rpath-link,$(SCANNER_LIB)
.PHONY: clamav-provider yara-provider provider-contract-test provider-test managed-lab managed-yara-lab managed-compare managed-deps
clamav-provider: build/censorate-clamav
yara-provider: build/censorate-yara
$(EXPORTERS): build/censorate-%: providers/main.cpp providers/%/scanner.hpp $(PROVIDER_SOURCES) | build
	$(CXX) $(CPPFLAGS) $(NATIVE_FLAGS) $(SCANNER_FLAGS) $< -l$* -lcrypto -o $@
$(AGENTS): build/managed-agent-%: lab/managed/agent.cpp providers/%/scanner.hpp $(PROVIDER_SOURCES) $(SERVICE_HEADERS) | build
	$(CXX) $(CPPFLAGS) $(NATIVE_FLAGS) $(SCANNER_FLAGS) $< -l$* -lcrypto -o $@
$(SCANNER_TESTS): build/scanner-test-%: tests/scanner.cpp providers/%/scanner.hpp $(PROVIDER_SOURCES) | build
	$(CXX) $(CPPFLAGS) $(NATIVE_FLAGS) $(SCANNER_FLAGS) $< -l$* -lcrypto -o $@
build/provider-contract-test: tests/provider.cpp $(EVIDENCE_SOURCES) | build
	$(CXX) $(CPPFLAGS) $(NATIVE_FLAGS) $(LDFLAGS) $< -lcrypto -o $@
provider-contract-test: build/provider-contract-test build/censorate
	node tests/provider.mjs
provider-test: provider-contract-test $(SCANNER_TESTS)
	LD_LIBRARY_PATH="$(PROVIDER_ROOT)/usr/lib/x86_64-linux-gnu$${LD_LIBRARY_PATH:+:$$LD_LIBRARY_PATH}" node tests/providers.mjs
build/managed-client: lab/managed/client.cpp $(SERVICE_HEADERS) | build
	$(CXX) $(CPPFLAGS) $(NATIVE_FLAGS) -s $< -o $@
WAZUH_SOURCES = providers/wazuh/protocol.hpp $(EVIDENCE_SOURCES)
.PHONY: wazuh-provider wazuh-test wazuh-deps managed-wazuh-lab managed-wazuh-compare
build/censorate-wazuh: providers/wazuh/main.cpp native/signed_feed.hpp $(WAZUH_SOURCES) | build
	$(CXX) $(CPPFLAGS) $(NATIVE_FLAGS) $(LDFLAGS) $< -lcrypto -o $@
build/wazuh-manager-export: providers/wazuh/manager.cpp $(WAZUH_SOURCES) | build
	$(CXX) $(CPPFLAGS) $(NATIVE_FLAGS) $(LDFLAGS) $< -lcrypto -o $@
build/managed-agent-wazuh: lab/managed/agent.cpp providers/wazuh/witness.hpp providers/observer.hpp $(WAZUH_SOURCES) $(SERVICE_HEADERS) | build
	$(CXX) $(CPPFLAGS) $(NATIVE_FLAGS) $(LDFLAGS) -DCENSORATE_WAZUH $< -lcrypto -o $@
wazuh-provider: build/censorate-wazuh build/wazuh-manager-export build/managed-agent-wazuh
wazuh-test: wazuh-provider
	node tests/wazuh.mjs
wazuh-deps: managed-deps
	bash lab/managed/wazuh/deps.sh
managed-wazuh-lab: private SELECTION = wazuh
managed-wazuh-compare: private SELECTION = compare-all
managed-wazuh-lab managed-wazuh-compare: wazuh-provider
managed-wazuh-compare: $(AGENTS) $(EXPORTERS)
managed-deps:
	sh lab/controller-deps.sh managed
managed-lab: private SELECTION = clamav
managed-yara-lab: private SELECTION = yara
managed-compare: private SELECTION = compare
managed-lab: build/managed-agent-clamav clamav-provider
managed-yara-lab: build/managed-agent-yara yara-provider
managed-compare: $(AGENTS) $(EXPORTERS)
remediation-lab remediation-clamav-lab readback-lab identity-lab managed-lab managed-yara-lab managed-compare managed-wazuh-lab managed-wazuh-compare: remediation-provider build/censorate-adapters build/managed-client build/services build/lab-adapter native
	sh lab/build.sh "$(LWIP_DIR)"
	sh lab/controller.sh managed $(SELECTION)

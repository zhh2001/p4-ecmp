P4C ?= p4c-bm2-ss
GO ?= go
PYTHON ?= python3

BUILD_DIR := build
P4_SOURCE := p4/ecmp.p4
P4INFO := $(BUILD_DIR)/ecmp.p4info.txtpb
BMV2_JSON := $(BUILD_DIR)/ecmp.json
CONTROLLER := $(BUILD_DIR)/ecmp-controller
NS_RUN := unshare --user --map-root-user --mount --net --pid --fork --mount-proc

.PHONY: all build run test clean

all: build

build: $(P4INFO) $(BMV2_JSON) $(CONTROLLER)

$(P4INFO) $(BMV2_JSON) &: $(P4_SOURCE)
	mkdir -p $(BUILD_DIR)
	$(P4C) --Werror --arch v1model --p4runtime-files $(P4INFO) -o $(BMV2_JSON) $<

$(CONTROLLER): controller/main.go go.mod go.sum
	mkdir -p $(BUILD_DIR)
	$(GO) build -trimpath -o $@ ./controller

run: build
	$(NS_RUN) env PYTHONDONTWRITEBYTECODE=1 $(PYTHON) mininet/topology.py

test: build
	$(GO) test -count=1 ./...
	$(GO) vet ./...
	PYTHONPYCACHEPREFIX=$(abspath $(BUILD_DIR)/pycache) $(PYTHON) -m py_compile mininet/topology.py tests/integration.py
	$(NS_RUN) env PYTHONDONTWRITEBYTECODE=1 $(PYTHON) tests/integration.py

clean:
	$(RM) -r -- $(BUILD_DIR)

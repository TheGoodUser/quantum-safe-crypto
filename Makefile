# Builds build/kembench. liboqs is looked for in third_party/oqs (where
# setup.sh installs it) and then in $HOME/oqs; override with OQS_PREFIX=...
#
#   make            build
#   make test       build and run the self-test and the Python unit tests
#   make clean      remove build/

OQS_PREFIX ?= $(firstword $(wildcard $(CURDIR)/third_party/oqs) $(wildcard $(HOME)/oqs))

CXX      ?= g++
CXXFLAGS ?= -O2
CXXFLAGS += -std=c++17 -Wall -Wextra -DKEMBENCH_CXXFLAGS='"$(strip $(CXXFLAGS_SHOWN))"'
CXXFLAGS_SHOWN := -O2 -std=c++17
CPPFLAGS += -I$(OQS_PREFIX)/include
LDFLAGS  += -L$(OQS_PREFIX)/lib -Wl,-rpath,$(OQS_PREFIX)/lib
LDLIBS   += -loqs -lssl -lcrypto

SRC := $(wildcard src/*.cpp)
OBJ := $(SRC:src/%.cpp=build/obj/%.o)
BIN := build/kembench

.PHONY: all test clean check-oqs

all: check-oqs $(BIN)

check-oqs:
	@if [ ! -f "$(OQS_PREFIX)/include/oqs/oqs.h" ]; then \
	    echo "liboqs not found (looked in third_party/oqs and $$HOME/oqs)."; \
	    echo "Run ./setup.sh first, or pass OQS_PREFIX=/path/to/liboqs."; exit 1; fi

$(BIN): $(OBJ)
	$(CXX) $(OBJ) $(LDFLAGS) $(LDLIBS) -o $@

build/obj/%.o: src/%.cpp $(wildcard src/*.hpp) | build/obj
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -c $< -o $@

build/obj:
	mkdir -p $@

test: all
	$(BIN) selftest
	python3 -m unittest discover -s tests -v

clean:
	rm -rf build

CXX      ?= g++
CXXFLAGS ?= -std=c++17 -O2 -g -Wall -Wextra -Wpedantic
SRC      := src/forwarder.cpp
HDR      := $(wildcard src/*.hpp)

all: pktfwd test_forwarder

pktfwd: src/main.cpp $(SRC) $(HDR)
	$(CXX) $(CXXFLAGS) -o $@ src/main.cpp $(SRC)

test_forwarder: tests/test_forwarder.cpp $(SRC) $(HDR)
	$(CXX) $(CXXFLAGS) -fsanitize=address,undefined -o $@ tests/test_forwarder.cpp $(SRC)

test: test_forwarder
	./test_forwarder

clean:
	rm -f pktfwd test_forwarder bench

.PHONY: all test clean

bench: tests/bench.cpp $(SRC) $(HDR)
	$(CXX) -std=c++17 -O3 -march=native -o $@ tests/bench.cpp $(SRC)
	./bench

.PHONY: bench

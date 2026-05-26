CXX=g++
CXXFLAGS=-std=c++11 -Wall -Wextra
LDLIBS=-lpcap

all: tcp-block

tcp-block: main.o mac.o ip.o
	$(CXX) $^ $(LDLIBS) -o $@

main.o: main.cpp ethhdr.h iphdr.h tcphdr.h mac.h ip.h
mac.o: mac.cpp mac.h
ip.o: ip.cpp ip.h

clean:
	rm -f tcp-block *.o

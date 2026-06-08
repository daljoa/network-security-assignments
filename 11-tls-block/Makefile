CXX=g++
CXXFLAGS=-std=c++11 -O2 -Wall -Wextra
LDLIBS=-lpcap

all: tls-block

tls-block: main.o packet.o tls_sni.o mac.o ip.o
	$(CXX) $^ $(LDLIBS) -o $@

main.o: main.cpp packet.h tls_sni.h mac.h ip.h
packet.o: packet.cpp packet.h ethhdr.h iphdr.h tcphdr.h mac.h ip.h
tls_sni.o: tls_sni.cpp tls_sni.h packet.h
mac.o: mac.cpp mac.h
ip.o: ip.cpp ip.h

clean:
	rm -f tls-block *.o

.PHONY: all clean

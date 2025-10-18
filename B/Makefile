CC := gcc
CFLAGS := -Wall -Wextra -O2

# Try to use pkg-config for libpcap if available
PCAP_CFLAGS := $(shell pkg-config --cflags libpcap 2>/dev/null)
PCAP_LIBS := $(shell pkg-config --libs libpcap 2>/dev/null)
ifeq ($(PCAP_LIBS),)
	# Fallback if pkg-config not available; assumes system default paths
	PCAP_LIBS := -lpcap
endif

LDFLAGS := $(PCAP_LIBS) -lpthread

TARGET := cshark
SRC := cshark.c

.PHONY: all clean run

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) $(PCAP_CFLAGS) -o $@ $^ $(LDFLAGS)

run: $(TARGET)
	@echo "Run with sudo for packet capture permissions:"
	@echo "  sudo ./$(TARGET)"

clean:
	rm -f $(TARGET)

.PHONY: check-deps
check-deps:
	@if ! pkg-config --exists libpcap; then \
	  echo "Note: pkg-config couldn't find libpcap. If build fails, install libpcap development headers."; \
	  echo "On Debian/Ubuntu: sudo apt-get install libpcap-dev"; \
	fi


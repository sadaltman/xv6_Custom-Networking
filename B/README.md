# C-Shark: The Terminal Packet Sniffer

Phases 1–4 implemented using libpcap (interface discovery, menu, sniff-all, detailed decoding, filtered sniffing, and last-session inspection).

Build:

```
make
```

Run (root required for capturing):

```
sudo ./cshark
```

Features:

- Lists all available interfaces at startup and lets you choose one by number
- Main menu options:
	1. Start Sniffing (All Packets)
	2. Start Sniffing (With Filters)
	3. Inspect Last Session (replays/decode all packets from last capture)
	4. Exit
- Decoding per packet:
	- L2 Ethernet: src/dst MAC, EtherType (with single VLAN tag support)
	- L3: IPv4 (TTL, ID, total length, flags, fragment offset), IPv6 (traffic class, flow label, payload length, next header), ARP (op, sender/target MAC/IP)
	- L4: TCP (ports, seq/ack, flags, window, checksum), UDP (ports, length, checksum)
	- L7: Service identification by common ports (HTTP/HTTPS/DNS) and hex+ASCII dump of first 64 bytes
- Filters (Option 2): Choose one of HTTP, HTTPS, DNS, ARP, TCP, UDP. A BPF filter is compiled and applied before capture.
- Last Session Storage (Phase 4):
	- The last sniffing session is stored in-memory up to MAX_PACKETS (default 10000).
	- Inspect Last Session replays the stored packets with the same decode formatting.
	- Starting a new session automatically frees memory from the previous one.
	- If no session has been run yet, the app shows a helpful message.
- Controls:
	- Ctrl+C: stop capture and return to menu
	- Ctrl+D: exit the application from anywhere (EOF on stdin)

Notes:

- If you don't see any traffic, try selecting a different interface (e.g., your Wi‑Fi or `any`).
- Promiscuous mode is enabled by default; a 1s read timeout is used for responsiveness.
- For evaluation, Wireshark can be used as a reference to compare packet counts and timing.

Troubleshooting:

- If build fails with libpcap errors, install development headers (e.g., libpcap-dev on Debian/Ubuntu).
- If you see no packets with filters, try removing the filter or selecting the correct interface (e.g., your Wi‑Fi device).
 - If you capture a large amount of traffic, storage is limited to MAX_PACKETS; the app will warn when storage is full.

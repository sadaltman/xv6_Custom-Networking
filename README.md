[![Review Assignment Due Date](https://classroom.github.com/assets/deadline-readme-button-22041afd0340ce965d47ae6ef1cefeee28c7c493a6346c4f15d667ab976d596c.svg)](https://classroom.github.com/a/MXQf8Ibj)

# OS & Custom Networking Project

This repository contains the implementation of three distinct sub-projects highlighting the core aspects of Operating Systems and Networking. The tasks are separated into three different parts, focused around advanced Memory Management (Swapping/Paging) modifying the xv6 OS kernel, Custom Packet Sniffing (`C-Shark`), and multithreaded Synchronization.

---

## Part A: xv6 Virtual Memory & Swapping (`A/`)

This directory contains robust modifications to the core of the educational **xv6 operating system**, primarily aimed at optimizing and safely expanding virtual memory capabilities. The focus is to allow user-space applications to perform as if they have more RAM than the physical system natively provides, using sophisticated disk-backed swapping and lazy allocation strategies. All enhancements were directly built into the low-level RISC-V architecture in `A/kernel/`. 

### 1. Lazy Page Allocation
Standard `sbrk()` operations typically allocate user memory directly into physical RAM instantly. To conserve physical memory and allocate only what is strictly accessed, `sbrk()` has been strategically refactored.
* **The `sbrklazy()` System Call (`sys_sbrk` inside `sysproc.c`):** Instead of explicitly invoking `kalloc()` instantly during a heap growth request, this system call simply expands the process's recorded memory size boundary (`myproc()->sz`) implicitly.
* **Page Fault Handling (`trap.c`):** When an application attempts to access (read/write/execute) these unallocated bounds, the RISC-V CPU halts via a **page fault trap** (`scause == 13` or `15`). The custom-built `vmfault()` handler instantly intervenes in `trap.c`, maps a secure physical zero-filled page on-the-fly (`mappages`), and silently resumes user-space execution in the background making it fully transparent to the running process.

### 2. Disk-Backed Paging System (Swapping)
When the overall system memory becomes entirely exhausted, instead of throwing an out-of-memory error or freezing, xv6 now leverages secondary block devices.
* **Swap Out (`vm.c`):** If no free memory exists during a kernel allocation request, a targeted physical page is gracefully extracted from the current active process. Its internal 4096-byte content is written completely into a distinct swap slot on the disk device leveraging block-I/O mechanisms via `virtio_disk.c`. Finally, its corresponding Page Table Entry (PTE) in the hardware pagetable is stripped of its `PTE_V` (valid) flag and marked with specific bitwise flags capturing the 64-bit disk-slot location.
* **Swap In (`trap.c` / `vm.c`):** Alternatively, if execution re-accesses a virtual address that currently lives on the disk (it causes a trap where `PTE_V` is cleared but a swap flag is present), a page fault occurs natively. The memory controller pauses execution, dynamically allocates a fresh physical page, and reads the pertinent page data back out of the disk space, placing it securely back into RAM, updating the PTE flags, and safely resuming continuous execution.

### 3. FIFO Victim Page Eviction 
Choosing which specific process's page to exile to disk during a memory-full state involves strict kernel-level scheduling guarantees prioritizing fairness.
* Implemented a distinct **First-In-First-Out (FIFO)** sequencing algorithm. Upon physical allocation, memory pages are tracked via an incrementing system-wide sequence counter (`next_fifo_seq`) bound structurally to `proc.h`. Driven through iterating kernel tracking structs, the eviction sub-system accurately pinpoints and evicts the absolute oldest initialized resident page system-wide crossing across all concurrent processes, thereby strictly preventing allocation starvation.

### 4. Direct Kernel Memory Diagnostics
Diagnostic visibility tools have been brought up into user space to validate the kernel.
* **`memstat` System Call:** Applications can interactively request deeply integrated footprint metadata (`struct proc_mem_stat`) populated natively by the kernel. This structure delivers real-time statuses mapping which specific pages are currently `RESIDENT` mapped inside physical RAM versus which pages have been completely `SWAPPED` to the drive/block-device.
* **Integrated Test Suite:** Thoroughly stress-tested via dedicated validation payloads like `swptest.c` (dirtying extreme page limits actively pushing OOM events to examine intensive disk swap-out and subsequent swap-in block speeds), `testlazy.c`, `pdtest.c` (forcing hard process shutdowns on swap full), and `memstattest.c` for asserting accurate struct `next_fifo_seq` behaviors.

**Building and Running xv6 Targeting `riscv64-softmmu`:**
The primary `Makefile` explicitly targets the RISC-V 64-bit architecture (`QEMU = qemu-system-riscv64`). Assuming you have a riscv-gnu-toolchain installed properly:
```bash
cd A
make qemu
```

---

## Part B: Custom Networking — C-Shark (`B/`)

**C-Shark** is a custom-built Terminal Packet Sniffer developed in C utilizing `libpcap`. It provides deep, interactive network visibility straight from your command line.

### Key Features
* **Interactive Interface Discovery**: Automatically detects and lists all available networking interfaces locally (e.g., `eth0`, `wlan0`, `any`) leveraging `pcap_findalldevs` to safely bind and start capturing. 
* **Deep Multi-Layer Packet Decoding**:
  * **L2 (Data Link)**: Ethernet headers (Source/Destination MAC, EtherType) with single VLAN tag support.
  * **L3 (Network)**: Thorough IPv4 & IPv6 inspection including TTL, fragmentation offsets, flags, flow labels, Next Header, as well as accurate ARP packet breakdowns.
  * **L4 (Transport)**: TCP and UDP analysis targeting specific ports, sequence/acknowledgment numbers, flags, checksums, and window sizes. 
  * **L7 (Application)**: Application-layer mapping for common services (HTTP, HTTPS, DNS) along with unified HEX and ASCII payload dumps (first 64 bytes) for straightforward debugging.
* **BPF Filter Sniffing**: Uses compiled Berkeley Packet Filters (BPF). You can dynamically limit capture bounds down to specific protocols like HTTP, HTTPS, DNS, ARP, TCP, or UDP directly from the sniffer's main menu.
* **Session Storage & Inspect**: C-Shark can dynamically retain your current sniffing session history in-memory (up to `MAX_PACKETS` defaulting to 10,000 packets per burst). Users can simply select "Inspect Last Session" to gracefully replay and decode previously stored communication bounds via raw bytes formatting.

**To build & run:**
```bash
cd B
make
sudo ./cshark
```
*Note: `sudo` is required to allow `libpcap` to invoke `pcap_open_live` onto interfaces in promiscuous mode for raw non-local packet capture.*

---

## Part C: Bakery Concurrency Simulation (`C/`)
This portion evaluates strict multi-threaded synchronization, precisely handling resource-constraints securely between customers and chefs in a simulated bakery setting (`bakery.c`).

* **Threading Engine**: Handled fully in C via POSIX threads (`pthreads`), avoiding deadlock through robust `pthread_mutex_t` locks, and synchronous phase gating holding states exactly using `pthread_barrier_t`.
* **Resource Prioritization Strategy**: Tests edge cases in multi-threading synchronization by constantly logging when states transition while actively enforcing shop capacity limits (maintaining a waiting sofa bounded strictly at `capacity 4` and maximum indoor shop `capacity 25`). It also implements secure serialization logic where Chefs structurally prioritize the payment processor (restricted by a mutual-exclusion register) strictly before concurrently processing long baking jobs (2 clock ticks per bake; 1 tick per customer intake).

**To run:**
```bash
cd C
make
./bakery < input.txt
```
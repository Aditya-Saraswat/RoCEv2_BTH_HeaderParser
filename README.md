# RoCEv2 BTH Header Parser
*(Usage of AI was only during learning and planning, ALL CODE WAS WRITTEN BY HAND)*

A C++17 command-line utility that parses raw Ethernet frames from `.pcap` capture files, filters for RoCEv2 traffic, and extracts key routing, congestion, and Base Transport Header (BTH) telemetry fields.

## Features

- **Zero External Dependencies:** Parses standard `.pcap` binary files directly using standard C++17 `<fstream>` without requiring `libpcap`.
- **Bounds-Safe & UB-Free:** Validates Ethernet (`0x0800`), dynamic IPv4 header lengths, UDP destination port (`4791` / `0x12B7`), and full 12-byte BTH bounds before reading fields via safe big-endian shift helpers.
- **Telemetry Extraction:** Decodes source/destination IPv4 addresses, IPv4 ECN-CE congestion flags (`0b11`), BTH `Opcode` (8-bit), `P_Key` (16-bit), `DestQP` (24-bit), and `PSN` (24-bit).

## Project Structure

- `bth_parser.hpp` — `RoCEv2Header` struct definition and parser function declaration.
- `bth_parser.cpp` — Layer validation, dynamic offset calculation, and big-endian field extraction.
- `main.cpp` — CLI argument handling, `.pcap` binary reader, formatted output, and summary statistics.
- `README.md` — Build instructions and sample output.

## Build & Run

Compile with any C++17-compliant compiler (GCC or Clang):

```bash
g++ -std=c++17 -O2 -Wall -Wextra -Werror main.cpp bth_parser.cpp -o bth_parser
```

Run the parser against a `.pcap` capture file:

```bash
./bth_parser rocev2_test.pcap
```

## Sample Output

```text
[Frame 1] 10.0.0.1 -> 10.0.0.2 | Opcode: 0x0a | P_Key: 0xffff | DestQP: 0x001234 | PSN: 256 | ECN-CE: false
[Frame 2] 10.0.0.1 -> 10.0.0.2 | Opcode: 0x0a | P_Key: 0xffff | DestQP: 0x001234 | PSN: 257 | ECN-CE: false
[Frame 4] 10.0.0.1 -> 10.0.0.2 | Opcode: 0x0a | P_Key: 0xffff | DestQP: 0x001234 | PSN: 261 | ECN-CE: true
[Frame 5] 10.0.0.3 -> 10.0.0.4 | Opcode: 0x04 | P_Key: 0x8001 | DestQP: 0xabcdef | PSN: 16777214 | ECN-CE: false
[Frame 7] 10.0.0.3 -> 10.0.0.4 | Opcode: 0x04 | P_Key: 0x8001 | DestQP: 0xabcdef | PSN: 16777215 | ECN-CE: true
[Frame 9] 10.0.0.3 -> 10.0.0.4 | Opcode: 0x04 | P_Key: 0x8001 | DestQP: 0xabcdef | PSN: 0 | ECN-CE: false
[Frame 10] 10.0.1.10 -> 10.0.1.11 | Opcode: 0x0c | P_Key: 0xffff | DestQP: 0x005678 | PSN: 16 | ECN-CE: false
[Frame 12] 10.0.1.10 -> 10.0.1.11 | Opcode: 0x0c | P_Key: 0xffff | DestQP: 0x005678 | PSN: 17 | ECN-CE: true
[Frame 14] 10.0.1.10 -> 10.0.1.11 | Opcode: 0x0c | P_Key: 0xffff | DestQP: 0x005678 | PSN: 18 | ECN-CE: false
[Frame 15] 10.0.0.1 -> 10.0.0.2 | Opcode: 0x0a | P_Key: 0xffff | DestQP: 0x001234 | PSN: 262 | ECN-CE: false

--- Summary ---
Total frames:   15
Valid RoCEv2:   10
Skipped frames: 5
```

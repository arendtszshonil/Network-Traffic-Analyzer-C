# Low-Level Network Traffic Analyzer (C / Npcap)

## Overview
A high-performance, raw socket packet sniffer written entirely in C. This tool interfaces directly with the Windows kernel network drivers via the WinPcap/Npcap API to capture, parse, and analyze real-time network traffic. 

Unlike high-level Python scripts, this project demonstrates a fundamental understanding of systems engineering, memory management, and the exact byte-level architecture of the TCP/IP stack.

## Technical Implementation
- **Systems Programming:** Bypasses standard OS application layers to read raw electrical data directly from the Network Interface Card (NIC).
- **Memory Casting:** Utilizes custom C `structs` mapped explicitly to the bit-length of IPv4 headers, using pointer arithmetic to navigate past the Ethernet frame and extract raw Source/Destination IPs.
- **Driver Integration:** Dynamically links to `wpcap.dll` at runtime to achieve promiscuous mode packet interception.

## The Value Proposition
This project highlights a deep, foundational understanding of network forensics. By manipulating memory pointers and casting raw byte arrays into protocol structures, this tool proves an intimate knowledge of how vulnerabilities (like buffer overflows or malformed packets) exist at the lowest levels of the OSI model.

## Compilation (Windows MSVC)
To compile this tool locally using the Microsoft Visual C++ Build Tools:
1. Ensure the [Npcap SDK](https://npcap.com/#download) is installed in WinPcap API-compatible mode.
2. Launch the Developer Command Prompt as an Administrator.
3. Run: `cl main.c /I "C:\path\to\Npcap-SDK\Include" /link /LIBPATH:"C:\path\to\Npcap-SDK\Lib" wpcap.lib ws2_32.lib`
# Lab 2 — Wireshark & Network Analysis

WATCH THIS VIDEO!!!!!!
https://www.loom.com/share/16d4d879587149f49e6aa79af0d5b3a7

**Platform:** Wireshark (Free) — Local Machine or Azure VM
**Domain:** Network Analysis
**Certification alignment:** CompTIA Network+ · Security+ · CySA+
**Cost:** $0 — Wireshark is permanently free and open source
**Time to complete:** 2–4 hours across multiple sessions

---

## 📌 Overview

This lab uses **Wireshark** to capture and analyse live network traffic — moving from packets on the wire up through DNS resolution, the TCP handshake, and application-layer data.

**The business problem this solves:** networks carry every piece of data an organisation produces — logins, database queries, file transfers, API calls. When something breaks — a service is unreachable, a user reports slow performance, a security alert fires — the network is almost always involved, and the only way to know what's actually happening is to look at the packets. This lab builds the foundational skill of capturing traffic, filtering it down to what matters, and reconstructing full conversations between hosts — the same skill set used to read cloud-native tools like Azure Network Watcher and VPC flow logs.

---

## 🏗️ Architecture — Traffic Flow

![Wireshark Network Analysis Architecture](./architecture-diagram.svg)

**Flow summary:** Internet → router/modem → local switch → network interface card (promiscuous mode) → Wireshark live capture (`.pcapng`) → display filters isolate DNS, TCP handshake, HTTP, and full-stream views.

---

## 🎯 Skills Demonstrated

| Skill | Real-world application |
|---|---|
| Capture live network traffic | The foundational skill — you cannot analyse what you cannot see |
| Apply display filters | Production captures generate millions of packets; filters find the 10 that matter in seconds |
| Read TCP handshakes | Recognising a normal handshake vs. an incomplete one tells you immediately whether a connection succeeded or failed |
| Identify DNS queries and responses | DNS is involved in virtually every network action — this transfers directly to cloud DNS troubleshooting |
| Spot cleartext credentials in HTTP | Hands-on demonstration of why HTTPS matters |
| Follow TCP streams | Reassemble a full conversation between two hosts from individual packets — essential for incident investigation |

---

## 🧰 Prerequisites

Wireshark is free, open source, requires no account, and never expires.

| OS | Install | Notes |
|---|---|---|
| Windows | [wireshark.org/download.html](https://www.wireshark.org/download.html) — `.exe` installer | Accept defaults; install **Npcap** when prompted — required to capture packets |
| macOS | `.dmg` installer | Allow **ChmodBPF** when prompted — grants access to network interfaces |
| Linux | Package manager | `sudo apt install wireshark` (Ubuntu/Debian) |

```bash
# Linux only — capture without root (log out/in after)
sudo usermod -aG wireshark $USER

# Verify install
wireshark --version
```

---

## 📖 Key Concepts

| Concept | Summary |
|---|---|
| **Packet** | A small unit of data with a header (source/destination IP, port) and payload. Large transfers are broken into many packets that travel independently and reassemble at the destination |
| **Protocol** | A ruleset for formatting and transmitting data — DNS resolves names, HTTP transfers web content, TCP guarantees delivery, ICMP handles ping/diagnostics |
| **TCP three-way handshake** | `SYN` ("I want to connect") → `SYN-ACK` ("acknowledged, here's mine") → `ACK` ("confirmed, ready to send"). A `SYN` with no `SYN-ACK` means the connection was refused or unreachable |
| **DNS** | Translates domain names to IP addresses. Every website visit, app connection, and email starts with a DNS query. If DNS breaks, everything appears broken |
| **HTTP vs HTTPS** | HTTP is unencrypted — anyone on the network path can read the payload, including submitted credentials. HTTPS adds TLS encryption on top so captured packets are unreadable |
| **Promiscuous mode** | Wireshark enables this automatically — the NIC captures every frame on the segment, not just traffic addressed to the local host. On switched networks this is mostly your own + broadcast traffic |
| **Capture vs. display filters** | Capture filters limit what's *recorded*. Display filters limit what's *shown*, non-destructively, so you can re-view the same capture through different lenses without re-capturing |

---

## 🚀 Guided Exercises

### Exercise A — Capture a DNS Lookup

```
1. Start a capture in Wireshark on the active interface
2. In a separate terminal window, run:
   nslookup google.com
3. Stop the capture in Wireshark
4. Apply the display filter: dns
5. Locate the query  → "Standard query A google.com"
6. Locate the response → "Standard query response A google.com"
7. Expand "Domain Name System (response)" → Answers
   → confirm the returned IP matches the terminal output
```

**What this showed:** the machine sent a DNS query for the A record (`type 1`) for `google.com`; the DNS server replied with an IP address, which the browser then used to connect. Unexpected DNS queries to unusual domains in a real capture are often the first sign of malware calling home to a C2 server.

### Exercise B — Watch the TCP Three-Way Handshake

```
1. Start a capture
2. Browse to http://example.com (HTTP, not HTTPS — easier to read)
3. Stop the capture
4. Run: nslookup example.com  → note the IP
5. Apply filter: tcp and ip.addr == <that IP>
6. Identify the sequence: SYN → SYN-ACK → ACK
```

| Packet | Flags | Meaning |
|---|---|---|
| 1st | `SYN` | Client: "I want to connect. Here is my sequence number." |
| 2nd | `SYN, ACK` | Server: "Received. Here is mine. Connection accepted." |
| 3rd | `ACK` | Client: "Confirmed. Connection open, ready to send data." |

A `SYN` with no `SYN-ACK` = refused/unreachable connection. An `RST` packet = forcibly closed connection. These two patterns are the most common things checked when diagnosing connectivity issues.

### Exercise C — Spot Cleartext Credentials (HTTP)

> ⚠️ Educational exercise only — only capture on networks and systems you own or have explicit permission to test.

```
1. Submit a test login form over HTTP (not HTTPS) on a system you own
2. Capture the traffic
3. Apply filter: http.request.method == POST
4. Inspect the "HTML Form URL Encoded" layer in the packet detail pane
   → username and password are visible in plaintext
```

**Why this matters:** without TLS, anyone on the network path — an ISP, a coffee-shop router, or an attacker performing a man-in-the-middle — can read submitted credentials exactly as typed. This is the practical proof security teams use to justify enforcing HTTPS everywhere.

### Exercise D — Follow a Full TCP Stream

```
1. Capture traffic while browsing an HTTP site
2. Right-click any HTTP packet → Follow → TCP Stream
3. Wireshark reassembles the full conversation
   → red = client request, blue = server response
```

This is how incident responders reconstruct what happened during a network event — individual packets are fragments, and the stream view shows the complete conversation: what data moved, what commands were sent, and what the server returned.

---

## 🔎 Essential Display Filters Reference

| Filter | Shows | When to use it |
|---|---|---|
| `dns` | All DNS queries/responses | Name resolution troubleshooting |
| `http` | Unencrypted HTTP traffic | Finding cleartext data |
| `tcp` | All TCP traffic | Starting point for connectivity investigations |
| `tcp.flags.syn == 1` | SYN packets only | Seeing connection attempts |
| `tcp.flags.reset == 1` | RST packets only | Finding refused/reset connections |
| `icmp` | Ping/ICMP traffic | Verifying basic reachability |
| `ip.addr == 192.168.1.1` | Traffic to/from an IP | Isolating one host in a busy capture |
| `ip.src == 10.0.0.5` | Traffic from a source IP | Isolating outbound traffic |
| `tcp.port == 443` | HTTPS traffic | Identifying encrypted web traffic |
| `http.request` | GET/POST requests | Spotting data exfiltration |

---

## 💾 Save and Export

```powershell
# Save a capture for later analysis
File → Save As → .pcapng format

# Export only packets matching the current filter
Apply the display filter first → File → Export Specified Packets → Displayed

# Re-open a saved capture
File → Open → select the .pcapng file

# Command-line capture with tshark (headless / remote servers)
tshark -i eth0 -w capture.pcapng -c 1000
# -i: interface   -w: output file   -c: stop after N packets
```

---

## ✅ Verification

| Check | How to verify |
|---|---|
| DNS capture | `dns` filter shows a query and response with matching transaction IDs |
| TCP handshake | Three sequential packets show `SYN`, `SYN-ACK`, `ACK` — explain each without notes |
| Display filters | Filter by IP, port, and protocol from memory |
| Stream reconstruction | Follow a TCP stream and read the full request/response as a conversation |
| File management | Save a capture, close Wireshark, reopen, confirm all packets load |

---

## 📎 Role Relevance

| Role | Application |
|---|---|
| Network Engineer | Diagnose connectivity issues by seeing exactly where packets are dropped or delayed |
| SOC Analyst | Identify malicious traffic patterns, extract indicators of compromise from packet captures |
| Cloud Security Engineer | The Wireshark mental model transfers directly to reading Azure Network Watcher and VPC flow logs |
| Help Desk | Prove a reported network issue is real and identify whether it's client-side or server-side |

---

## 🧹 Cleanup

- Deleted any `.pcapng` files containing captured credentials or sensitive data after the demonstration was documented
- Confirmed Exercise C was only run against a test login form on a system I own — no third-party or production systems were targeted

---

## 📝 Lessons Learned

*(Add your own notes here — what surprised you, what you'd do differently, and any real-world parallels you noticed while building this.)*

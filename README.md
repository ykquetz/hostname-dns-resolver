# Hostname / DNS Resolver

[Türkçe](README.tr.md)

A Python 3 tool that resolves the hostname of a given IP address and the IP addresses of a given domain name using `socket`, measures the query time, cross-checks the result with forward-confirmed reverse DNS (FCrDNS) and appends every finding to a JSON log with a severity level and a recommendation.

Developed as an individual end-of-term project (Topic 4 – Hostname/DNS Resolver). It is meant to run **only in an isolated lab environment** (Kali Linux / Metasploitable on a VirtualBox Host-Only network).

## Features

- Input validation for IPv4 addresses and domain names / local hostnames
- Rejects malformed IPs (out-of-range octets, leading zeros such as `010.0.0.1`)
- Blocks reverse lookups to IP addresses outside private lab ranges (`127.x`, `10.x`, `172.16–31.x`, `192.168.x`) before any packet is sent
- Forward DNS (domain → IP) and reverse DNS (IP → hostname) with a 3 second timeout
- Query time in milliseconds; the threshold (13 ms) is derived from the last two digits of the student number
- FCrDNS cross-check: `Verified`, `Mismatch`, `No PTR record`
- Severity levels `Low`, `Medium`, `High`, `Critical` with a recommendation for each finding
- Appends results to `dns_gunlugu.json`, keeps a severity summary, and recovers from a corrupted log file

## Requirements

Python 3 standard library only: `re`, `os`, `json`, `socket`, `sys`, `datetime`.

## Usage

```bash
python3 hostname_dns_resolver.py
```

The program asks for one or more targets, separated by commas or spaces.

Targets can also be given as arguments:

```bash
python3 hostname_dns_resolver.py 127.0.0.1,localhost,192.168.56.101,metasploitable.lab
```

## Severity rules

| Severity | When |
|---|---|
| Critical | Target or resolved IP is outside the isolated lab range, or forward and reverse records do not match |
| High | Invalid input, no DNS record found, or the query timed out |
| Medium | Query time is at or above the 13 ms threshold, or the IP has no PTR record |
| Low | Resolution is consistent and faster than the threshold |

## Log file

Each run appends its records to `dns_gunlugu.json` in the working directory. Each record contains: time, target, query type, resolved value, cross-check result, query time, threshold, status, severity and recommendation.

## Version history

The tool was developed in four stages, each pushed as a separate commit:

1. Input validation and basic socket DNS resolution
2. Query timing, FCrDNS cross-check and severity analysis
3. Appending JSON log and reporting
4. Separate handling of PTR and forward lookup errors, stricter input validation

## Legal notice

Use this tool only on systems you own or are authorized to test. Unauthorized testing of external systems is illegal (Turkish Penal Code articles 243/244).

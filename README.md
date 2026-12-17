# Whois / DNS Lookup

A Python 3 reconnaissance tool that gathers WHOIS registration data and DNS records (A, AAAA, MX, NS, TXT, CNAME, SOA, PTR) for a domain or IP address in one shot.

## Requirements

```bash
pip install -r requirements.txt
```

## Usage

```bash
# Full lookup (WHOIS + DNS)
python3 whois_dns_lookup.py -t example.com

# Reverse lookup on an IP
python3 whois_dns_lookup.py -t 93.184.216.34

# Skip WHOIS, DNS only
python3 whois_dns_lookup.py -t example.com --no-whois

# Save report to JSON
python3 whois_dns_lookup.py -t example.com -o report.json
```

| Argument | Description |
|---|---|
| `-t`, `--target` | Target domain or IP address |
| `-o`, `--output` | Save results to a JSON file |
| `--no-whois` | Skip WHOIS lookup |
| `--no-dns` | Skip DNS record lookup |

## Example output

```
[+] Target  : example.com
[+] Started : 2024-01-01 12:00:00

=======================================================
  IP Resolution: example.com
=======================================================
  example.com -> 93.184.216.34

=======================================================
  WHOIS: example.com
=======================================================
  Domain Name         : EXAMPLE.COM
  Registrar           : RESERVED-Internet Assigned Numbers Authority
  Creation Date       : 1995-08-14
  Expiration Date     : 2024-08-13

=======================================================
  DNS Records: example.com
=======================================================

  [A]
    93.184.216.34

  [MX]
    0 .

  [NS]
    a.iana-servers.net.
    b.iana-servers.net.

  [TXT]
    "v=spf1 -all"
```

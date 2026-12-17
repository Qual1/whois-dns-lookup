#!/usr/bin/env python3

import argparse
import socket
import sys
import json
from datetime import datetime

try:
    import whois
except ImportError:
    print("[-] Missing dependency: pip install python-whois")
    sys.exit(1)

try:
    import dns.resolver
    import dns.reversename
except ImportError:
    print("[-] Missing dependency: pip install dnspython")
    sys.exit(1)


def get_arguments():
    parser = argparse.ArgumentParser(description="Gather WHOIS and DNS information for a domain or IP")
    parser.add_argument("-t", "--target", dest="target", required=True,
                        help="Target domain or IP address")
    parser.add_argument("-o", "--output", dest="output", default=None,
                        help="Save results to a JSON file")
    parser.add_argument("--no-whois", dest="no_whois", action="store_true",
                        help="Skip WHOIS lookup")
    parser.add_argument("--no-dns", dest="no_dns", action="store_true",
                        help="Skip DNS record lookup")
    return parser.parse_args()


def is_ip(target):
    try:
        socket.inet_aton(target)
        return True
    except socket.error:
        return False


def do_whois(target):
    print(f"\n{'='*55}")
    print(f"  WHOIS: {target}")
    print(f"{'='*55}")
    try:
        w = whois.whois(target)
        fields = {
            "Domain Name"      : w.domain_name,
            "Registrar"        : w.registrar,
            "Creation Date"    : w.creation_date,
            "Expiration Date"  : w.expiration_date,
            "Updated Date"     : w.updated_date,
            "Name Servers"     : w.name_servers,
            "Status"           : w.status,
            "Emails"           : w.emails,
            "Org"              : w.org,
            "Country"          : w.country,
        }
        result = {}
        for key, value in fields.items():
            if value:
                # Flatten lists for display
                display = ", ".join(str(v) for v in value) if isinstance(value, list) else str(value)
                print(f"  {key:<20}: {display}")
                result[key] = value
        return result
    except Exception as e:
        print(f"  [-] WHOIS failed: {e}")
        return {}


def do_dns(target):
    print(f"\n{'='*55}")
    print(f"  DNS Records: {target}")
    print(f"{'='*55}")

    record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]
    results = {}

    for rtype in record_types:
        try:
            answers = dns.resolver.resolve(target, rtype, lifetime=5)
            records = [str(r) for r in answers]
            results[rtype] = records
            print(f"\n  [{rtype}]")
            for r in records:
                print(f"    {r}")
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
            pass
        except Exception as e:
            print(f"  [{rtype}] Error: {e}")

    # Reverse DNS if target is an IP
    if is_ip(target):
        try:
            rev = dns.reversename.from_address(target)
            ptr = str(dns.resolver.resolve(rev, "PTR")[0])
            results["PTR"] = [ptr]
            print(f"\n  [PTR]")
            print(f"    {ptr}")
        except Exception:
            pass

    return results


def do_ip_resolve(target):
    print(f"\n{'='*55}")
    print(f"  IP Resolution: {target}")
    print(f"{'='*55}")
    try:
        ip = socket.gethostbyname(target)
        print(f"  {target} -> {ip}")
        return ip
    except socket.gaierror as e:
        print(f"  [-] Could not resolve: {e}")
        return None


if __name__ == "__main__":
    options = get_arguments()
    target = options.target.strip().lstrip("https://").lstrip("http://").rstrip("/")

    print(f"\n[+] Target  : {target}")
    print(f"[+] Started : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    report = {"target": target, "timestamp": str(datetime.now())}

    # Resolve IP if domain
    if not is_ip(target):
        ip = do_ip_resolve(target)
        if ip:
            report["ip"] = ip

    # WHOIS
    if not options.no_whois:
        whois_data = do_whois(target)
        report["whois"] = whois_data

    # DNS
    if not options.no_dns and not is_ip(target):
        dns_data = do_dns(target)
        report["dns"] = dns_data

    # Reverse DNS only for IPs
    if is_ip(target) and not options.no_dns:
        dns_data = do_dns(target)
        report["dns"] = dns_data

    # Save output
    if options.output:
        with open(options.output, "w") as f:
            json.dump(report, f, indent=4, default=str)
        print(f"\n[+] Report saved to {options.output}")

    print(f"\n[*] Done.\n")

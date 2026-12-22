# connectivity-test-zone

`connectivity-test-zone` enumerates DNS subdomains for one or more target domains,
resolves each hostname, tests selected TCP ports, collects TLS certificate
metadata from discovered services, and emits JSON-first results for authorized
asset inventory and security assessment evidence collection.

## Responsible use

Use this tool only for authorized security testing, asset inventory, and network
administration. See [DISCLAIMER.md](DISCLAIMER.md) for details.

## What it does

- Runs `subfinder` for the supplied domain or each domain in a supplied text file.
- Includes each supplied domain itself in the connectivity scan, even when no
  subdomains are discovered.
- Optionally brute-forces DNS names with `dnsx` and a supplied wordlist, then
  merges those results with `subfinder` output.
- Optionally enumerates HTTP virtual hosts, then merges those results with the
  other discovered names.
- Resolves each hostname before scanning.
- Skips `nmap` for unresolved names.
- Tests selected TCP ports with `nmap`.
- Optionally runs nmap service/version detection with `-sV --version-light`.
- Optionally runs safe/default NSE scripts and stores structured script output.
- Optionally checks VPN exposure: PPTP over TCP, and IKE/IPsec and L2TP over UDP.
- Optionally reports confirmed, fix-now findings with remediation steps in
  `actionable_findings`.
- Attempts a TLS handshake on each open port and records discovered certificate
  metadata.
- Optionally collects HTTP response evidence, including selected headers, page
  title, redirects, and advisory security header assessments.
- Optionally runs `wafw00f` against open HTTP/HTTPS endpoints and records WAF
  detection results.
- Optionally runs `nuclei` against discovered HTTP/HTTPS endpoints and stores
  JSONL findings as hypotheses requiring validation.
- Optionally runs OWASP ZAP baseline scans through Docker and stores passive
  scanner alerts as hypotheses requiring validation.
- Adds advisory `prioritization_hints` for downstream report generation.
- Optionally queries ipinfo.io Lite for geolocation, ASN, and ISP/organization
  metadata for each resolved target IP.
- Optionally queries RDAP registration data for each supplied DNS zone using the
  IANA RDAP bootstrap.
- Suppresses noisy output from enumeration tools and `nmap` while printing
  progress messages.
- Writes colorized JSON to the console through `jq -C`.
- Optionally saves plain valid JSON with no ANSI color codes.
- Includes the local outbound source IP address and run date/time in the
  top-level JSON object.

## Crash-safe progress (checkpoint and resume)

With `--outjson`, each target's result is appended to
`<outdir>/connectivity-results.checkpoint.jsonl` as soon as that target is
scanned, and flushed to disk. A crash, kill, VPN drop, or Ctrl-C loses at most the
target in progress. Use `--checkpoint FILE` to choose another path.

If one target raises an error, the run records it in that target's
`scan_error` field, discards its partial hints, and moves on to the next target.

Rerun the same command with `--resume` to keep the targets already in the
checkpoint and scan only the rest. A torn last line from a crash is ignored.
Without `--resume`, a run starts a fresh checkpoint.

```bash
./connectivity-test-zone.sh -df targets.txt --php2shell -oj -od results/run1
# crashed or interrupted? pick up where it stopped:
./connectivity-test-zone.sh -df targets.txt --php2shell -oj -od results/run1 --resume
```

## JSON schema

```json
{
  "domain": "example.com",
  "source_ip": "192.0.2.10",
  "run_datetime": "6/26/2026 2:41 PM EDT",
  "registration": {
    "registrar_whois_server": "whois.namecheap.com",
    "registrar_url": "http://www.namecheap.com",
    "updated_date": "2026-07-01T08:35:27Z",
    "creation_date": "2026-07-01T08:35:27Z",
    "expiration_date": "2027-07-01T08:35:27Z",
    "registrar": "NAMECHEAP INC",
    "registrant_name": "Redacted for Privacy",
    "registrant_organization": "Withheld for Privacy ehf",
    "registrant_street": "Kalkofnsvegur 2",
    "registrant_city": "Reykjavik",
    "registrant_state_province": "Capital Region",
    "registrant_postal_code": "101",
    "registrant_country": "IS",
    "registrant_phone": "+354.4212434"
  },
  "results": [
    {
      "target": "api.example.com",
      "ipaddress": "192.0.2.20",
      "resolved": true,
      "connected": true,
      "ports": [80, 443],
      "services": [
        {
          "port": 443,
          "protocol": "tcp",
          "state": "open",
          "name": "https",
          "product": "nginx",
          "version": "1.24.0",
          "extrainfo": null,
          "tunnel": "ssl",
          "confidence": "10"
        }
      ],
      "tls_certificates": [
        {
          "ports": [443],
          "issuer": "commonName=Example Issuer",
          "subject": "commonName=api.example.com",
          "subject_alternative_names": ["api.example.com", "shop.example.net"],
          "unrelated_subject_alternative_names": ["shop.example.net"],
          "thumbprint": "C1F4A64C8D2D3B7A2F4B1F2D5F63A1B9E1D0B938254F0B7C8A9D123456789ABC",
          "expiration": "December 15, 2026 at 11:59:59 PM UTC",
          "expired": false,
          "expires_soon": false,
          "days_until_expiration": 167
        }
      ],
      "http": {
        "checked": true,
        "endpoints": [
          {
            "url": "https://api.example.com",
            "port": 443,
            "reachable": true,
            "status_code": 200,
            "final_url": "https://api.example.com/login",
            "title": "Login",
            "server": "nginx",
            "headers": {
              "strict-transport-security": "max-age=31536000",
              "content-security-policy": null,
              "x-frame-options": "DENY",
              "x-content-type-options": "nosniff",
              "referrer-policy": "same-origin",
              "permissions-policy": null,
              "cross-origin-opener-policy": null,
              "cross-origin-embedder-policy": null,
              "cross-origin-resource-policy": null,
              "access-control-allow-origin": null,
              "access-control-allow-credentials": null,
              "cache-control": "no-store",
              "x-powered-by": null
            },
            "security_headers": {
              "content_security_policy": {
                "present": false,
                "value": null,
                "assessment": "missing",
                "recommendation": "Consider implementing a Content-Security-Policy."
              }
            },
            "security_header_summary": {
              "score": 8,
              "max_score": 12,
              "rating": "Good",
              "missing_headers": ["Content-Security-Policy", "Permissions-Policy"]
            },
            "security_header_findings": [
              {
                "category": "HTTP Security Headers",
                "severity_hint": "low",
                "title": "Content-Security-Policy header is missing",
                "target": "https://api.example.com",
                "port": 443,
                "evidence": {
                  "header": "Content-Security-Policy"
                },
                "recommendation": "Consider implementing a Content-Security-Policy."
              }
            ],
            "error": null
          }
        ]
      },
      "waf": {
        "checked": true,
        "detected": true,
        "products": ["Example WAF"],
        "endpoints": [
          {
            "url": "https://api.example.com",
            "port": 443,
            "checked": true,
            "detected": true,
            "products": ["Example WAF"]
          }
        ]
      },
      "nse": [
        {
          "port": 443,
          "script_id": "http-title",
          "output": "Example App"
        }
      ],
      "host_nse": [],
      "ipinfo": {
        "ip": "192.0.2.20",
        "asn": "AS64496",
        "as_name": "Example ISP, Inc.",
        "as_domain": "example.net",
        "country_code": "US",
        "country": "United States",
        "continent_code": "NA",
        "continent": "North America"
      }
    }
  ],
  "nuclei": {
    "checked": true,
    "severities": "info,low,medium,high,critical",
    "findings": [
      {
        "template_id": "example-template",
        "name": "Example Finding",
        "severity": "info",
        "matched_at": "https://api.example.com",
        "host": "api.example.com",
        "port": "443",
        "type": "http",
        "raw": {}
      }
    ],
    "errors": []
  },
  "zap": {
    "checked": true,
    "mode": "baseline-passive",
    "image": "ghcr.io/zaproxy/zaproxy:stable",
    "spider_minutes": 1,
    "timeout_minutes": 5,
    "max_endpoints": 10,
    "findings": [
      {
        "target": "https://api.example.com",
        "mode": "baseline-passive",
        "alerts": [
          {
            "target": "https://api.example.com",
            "plugin_id": "10020",
            "alert": "X-Frame-Options Header Not Set",
            "risk": "Medium",
            "confidence": "Medium",
            "instances_count": 1,
            "raw": {}
          }
        ],
        "errors": [],
        "exit_code": 0
      }
    ],
    "errors": []
  },
  "prioritization_hints": [
    {
      "target": "https://api.example.com",
      "port": 443,
      "severity_hint": "low",
      "category": "HTTP Security Headers",
      "reason": "Content-Security-Policy header is missing; requires validation.",
      "validation": "Confirm application context before reporting."
    }
  ],
  "actionable_findings": {
    "checked": true,
    "intrusive_checks": false,
    "summary": {
      "total": 1,
      "severity_counts": { "critical": 0, "high": 1, "medium": 0, "low": 0 },
      "highest_severity": "high",
      "confirmed": 1,
      "version_based": 0,
      "fix_first": [
        {
          "id": "A-001",
          "severity": "high",
          "title": "Anonymous FTP login is allowed",
          "target": "ftp.example.com",
          "port": 21,
          "first_step": "Disable anonymous login in the FTP server configuration."
        }
      ]
    },
    "findings": [
      {
        "id": "A-001",
        "check": "FTP_ANON",
        "severity": "high",
        "priority": "P2",
        "category": "authentication",
        "title": "Anonymous FTP login is allowed",
        "target": "ftp.example.com",
        "ipaddress": "192.0.2.30",
        "port": 21,
        "confidence": "confirmed",
        "impact": "An attacker can read files with no password. If upload is enabled, an attacker can store files.",
        "evidence": {
          "nse_script": "ftp-anon",
          "output": "Anonymous FTP login allowed (FTP code 230)"
        },
        "cves": [],
        "remediation": {
          "steps": [
            "Disable anonymous login in the FTP server configuration.",
            "Replace FTP with SFTP and named accounts."
          ],
          "verification": "Run 'nmap --script ftp-anon -p <port> <target>'. The script must report no anonymous login."
        }
      }
    ]
  },
  "tool_metadata": {
    "schema_version": "2.0",
    "features_enabled": {
      "service_version": true,
      "nse": true,
      "http_evidence": true,
      "nuclei": true,
      "zap": true
    }
  }
}
```

## Dependencies

- `dnsx` when using `--wordlist`
- `gobuster` when using `--vhosts` or `--vhost-wordlist`
- `wafw00f` when using `--waf`
- `whois` when using `--whois`
- `nuclei` when using `--nuclei`
- `docker` when using `--zap`
- `nmap`
- `subfinder`
- `python3`
- `jq`
- `sed`
- `grep`
- `sort`
- `wc`
- `tr`
- `date`
- `mktemp`
- `mkdir`
- `cp`
- `cat`
- `rm`

## macOS installation

Install common dependencies with Homebrew:

```bash
brew install gobuster jq nmap pipx shellcheck shfmt
```

Install `subfinder` with Go:

```bash
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
```

Install `dnsx` with Go:

```bash
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
```

Install `nuclei` with Go if you plan to use `--nuclei`:

```bash
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
```

Install Docker Desktop and pull the ZAP stable image if you plan to use
`--zap`:

```bash
brew install --cask docker
docker pull ghcr.io/zaproxy/zaproxy:stable
```

Ensure your Go binary path is on `PATH`. A common setup is:

```bash
export PATH="$PATH:$HOME/go/bin"
```

Install `wafw00f` if you plan to use `--waf`:

```bash
pipx install wafw00f
```

## Linux installation

On Debian/Ubuntu, install common packages with:

```bash
sudo apt update
sudo apt install -y gobuster jq nmap pipx python3 sed grep coreutils findutils
```

Install `subfinder` with Go:

```bash
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
```

Install `dnsx` with Go:

```bash
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
```

Install `nuclei` with Go if you plan to use `--nuclei`:

```bash
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
```

Install Docker and pull the ZAP stable image if you plan to use `--zap`:

```bash
sudo apt install -y docker.io
sudo systemctl enable --now docker
docker pull ghcr.io/zaproxy/zaproxy:stable
```

Ensure your Go binary path is on `PATH`. A common setup is:

```bash
export PATH="$PATH:$HOME/go/bin"
```

Install `wafw00f` if you plan to use `--waf`:

```bash
pipx install wafw00f
```

## Usage

```console
./connectivity-test-zone.sh -h
```

This will display help for the tool. Here are all the switches it supports.

```text
Usage:
  ./connectivity-test-zone.sh --domain example.com [options]
  ./connectivity-test-zone.sh -d example.com [options]
  ./connectivity-test-zone.sh --domains-file domains.txt [options]
  ./connectivity-test-zone.sh -df domains.txt [options]

Options:
  -d,  --domain           DNS zone / root domain to enumerate
  -df, --domains-file     Text file containing DNS zones / root domains to enumerate
  -wl, --wordlist         Optional DNS brute-force wordlist.
                          Runs active dnsx enumeration in addition to subfinder.
  -r,  --resolvers        Optional resolver list for dnsx.
                          Comma-separated resolvers or a resolvers file.
  -vh, --vhosts           Run vhost enumeration.
                          Defaults to ./vhost-wordlist.txt beside the script.
  -vwl,--vhost-wordlist   Optional vhost wordlist.
                          Implies --vhosts.
  -vs, --vhost-scheme     URL scheme for vhost checks.
                          Default: https
  -vu, --vhost-url        Optional base URL for vhost checks.
                          Useful when the root domain does not resolve.
  -wf, --waf              Run WAF detection with wafw00f for open HTTP/HTTPS
                          endpoints.
  -ii, --ipinfo           Add ipinfo.io Lite geolocation and ASN data for each
                          resolved target IP.
                          Requires IPINFO_API_KEY in the environment.
  -wi, --whois            Add registration data for each supplied DNS zone.
                          Uses RDAP first, then local whois as a fallback.
  -sv, --service-version  Run nmap service/version detection with
                          -sV --version-light.
  --nse                   Run nmap NSE scripts. Defaults to default,safe.
  --nse-scripts           NSE script set to use with --nse.
                          Default: default,safe
  --vpn                   Check VPN exposure: adds PPTP (TCP 1723) to the port
                          list if missing and probes IKE/IPsec and L2TP on
                          UDP 500, 1701, and 4500. Requires root.
  --actionable            Report confirmed, fix-now findings with remediation
                          steps in actionable_findings. Runs a fixed set of
                          safe NSE scripts on open ports and requests six
                          sensitive paths per web endpoint. Implies
                          --service-version and --http-evidence. No exploit
                          payloads.
  --actionable-intrusive  Implies --actionable. Adds four NSE scripts from
                          the nmap "intrusive" category: ssl-enum-ciphers,
                          ssh-auth-methods, mysql-empty-password, and
                          smtp-open-relay. Requires explicit authorization.
  -he, --http-evidence    Collect basic HTTP response evidence and advisory
                          security header assessments.
  --http-timeout          HTTP request timeout in seconds.
                          Default: 10
  -nu, --nuclei           Run nuclei against discovered HTTP/HTTPS endpoints.
  --nuclei-severities     Nuclei severities to include.
                          Default: info,low,medium,high,critical
  --nuclei-headless       Enable headless Nuclei templates (requires Chrome/Chromium).
  --nuclei-templates      Optional nuclei template path.
  -zap, --zap             Run OWASP ZAP baseline scan through Docker against
                          discovered HTTP/HTTPS endpoints.
  --zap-image             Docker image for ZAP baseline scans.
                          Default: ghcr.io/zaproxy/zaproxy:stable
  --zap-spider-minutes    Minutes for ZAP baseline spidering per endpoint.
                          Default: 1
  --zap-timeout-minutes   Max minutes to wait for each ZAP baseline scan.
                          Default: 5
  --zap-max-endpoints     Maximum HTTP/HTTPS endpoints to scan with ZAP.
                          Default: 10
  --rate-delay            Delay in seconds between optional evidence requests.
                          Default: 0
  -p,  --ports            Comma-separated ports to test
                          Default: 20,21,22,23,25,53,80,88,111,135,139,389,443,445,464,593,636,1433,1521,1723,2049,2379,2380,3268,3269,3306,3389,5432,5672,5900,5985,5986,6379,6443,8000,8080,8081,8433,8443,9000,9200,9389,10250,27017
  -oj, --outjson          Save JSON output to a file
  -od, --outdir           Output directory for JSON file
                          Only used when --outjson is present
                          Default with --outjson: current directory
  -h,  --help             Help

```

Common runs:

```console
./connectivity-test-zone.sh --domain example.com
./connectivity-test-zone.sh -d example.com
./connectivity-test-zone.sh --domains-file domains.txt
./connectivity-test-zone.sh -df domains.txt
./connectivity-test-zone.sh --domain example.com --wordlist ad-dns.txt
./connectivity-test-zone.sh -d example.com -wl ad-dns.txt
./connectivity-test-zone.sh -df domains.txt -wl wordlist.txt -oj
./connectivity-test-zone.sh -df domains.txt -wl ad-dns.txt -r 10.0.0.10,10.0.0.11
./connectivity-test-zone.sh --domain example.com --vhosts
./connectivity-test-zone.sh -d example.com -vh -vwl vhost-wordlist.txt
./connectivity-test-zone.sh -d example.com --vhosts --vhost-url https://192.0.2.10
./connectivity-test-zone.sh --domain example.com --waf
./connectivity-test-zone.sh -d example.com -wf
./connectivity-test-zone.sh --domain example.com --ipinfo
./connectivity-test-zone.sh -d example.com -ii
./connectivity-test-zone.sh --domain example.com --whois
./connectivity-test-zone.sh -d example.com -wi
./connectivity-test-zone.sh -d example.com -oj -sv -he
./connectivity-test-zone.sh -d example.com -oj -sv --nse --nse-scripts "default,safe"
./connectivity-test-zone.sh -d example.com -oj -sv -he -nu
./connectivity-test-zone.sh -d example.com -oj -sv -he -nu -zap
sudo ./connectivity-test-zone.sh -d example.com -oj --vpn
./connectivity-test-zone.sh -d example.com -oj --actionable
./connectivity-test-zone.sh -d example.com -oj --actionable-intrusive
./connectivity-test-zone.sh --domain example.com --ports 22,80,443
./connectivity-test-zone.sh -d example.com -p 22,80,443
./connectivity-test-zone.sh --domain example.com --outjson
./connectivity-test-zone.sh -d example.com -oj
./connectivity-test-zone.sh --domain example.com --outjson --outdir ./results
./connectivity-test-zone.sh -d example.com -oj -od ./results
```

Default ports:

```text
20,21,22,23,25,53,80,88,111,135,139,389,443,445,464,593,636,1433,1521,1723,2049,2379,2380,3268,3269,3306,3389,5432,5672,5900,5985,5986,6379,6443,8000,8080,8081,8433,8443,9000,9200,9389,10250,27017
```

Use `--ports` or `-p` to override the default list.
TLS certificate collection is automatic for any open port in the selected port
list that accepts a TLS handshake.

Use `--domains-file` or `-df` to read root domains from a text file, one domain
per line. Empty lines are ignored. If the file does not exist, the script exits
with an error before scanning. Each listed domain is included as a scan target
alongside any discovered subdomains.

Use `--wordlist` or `-wl` to run active DNS brute-force enumeration with `dnsx`
in addition to the passive `subfinder` enumeration. The wordlist should contain
subdomain labels such as `dc01`, `ldap`, or `vpn`, one per line. Resolved names
from `dnsx` are merged with `subfinder` results and deduplicated before the
connectivity scan.

Use `--resolvers` or `-r` with `--wordlist` to send the active `dnsx` queries to
specific DNS resolvers. This can be a comma-separated resolver list or a resolver
file accepted by `dnsx`.

Use `--vhosts` or `-vh` to run vhost enumeration for each root domain.
By default this uses the bundled `vhost-wordlist.txt`. Use `--vhost-wordlist` or
`-vwl` to provide a custom list. Vhost results are filtered to names inside the
current root domain and merged with other discovered targets before the
connectivity scan.

Use `--vhost-scheme` or `-vs` to choose the base URL scheme used for vhost
checks. The default is `https`; valid values are `http` and `https`.

Use `--vhost-url` or `-vu` when the root domain itself does not resolve but you
know the web server URL or IP address to probe. The vhost check appends and tests
hostnames under each root domain.

Use `--waf` or `-wf` to run `wafw00f` against open HTTP/HTTPS endpoints found by
the port scan. This is opt-in because it adds an additional request-driven check
per web endpoint and can noticeably increase runtime on large target sets.

Use `--ipinfo` or `-ii` to query ipinfo.io Lite for each resolved target IP and
add an `ipinfo` object to that target's JSON result. This is opt-in because it
sends discovered target IPs to ipinfo.io and requires an API key.

Set the API key in the `IPINFO_API_KEY` environment variable before running:

```bash
export IPINFO_API_KEY="<your ipinfo.io API key>"
```

For regular use, prefer loading the variable from secure storage instead of
leaving the key in shell history or dotfiles. On Linux desktops, store and read
it with Secret Service tools such as `secret-tool`. On macOS, store it in
Keychain and read it with the `security` command.

If `--ipinfo` is present but `IPINFO_API_KEY` is not set, the script prints a
yellow warning near startup and omits `ipinfo` from the JSON output.

Use `--whois` or `-wi` to add registration data for each supplied DNS zone. The
script downloads `https://data.iana.org/rdap/dns.json`, selects the authoritative
RDAP endpoint for the domain suffix, and requests the domain registration object
from that endpoint. If RDAP omits requested fields, the script falls back to the
local `whois` command, first with the default registry lookup and then with the
referred registrar WHOIS server when one is available. RDAP and WHOIS responses
may still omit registrant contact fields or replace them with privacy/redaction
values, depending on registry and registrar policy.
Registrar WHOIS referrals that are returned as URLs, such as
`https://whois.trustname.com/`, are normalized to hostnames before querying port
43.

## Pentest evidence collection

All pentest-oriented evidence features are opt-in and intended for authorized
testing only. They collect structured observations for analyst review and
downstream report generation. They do not perform automatic exploitation,
credential attacks, payload delivery, persistence, evasion, or
post-exploitation.

### PHP CVE exposure checks (PHP2Shell)

`--http-evidence` (`-he`) also checks `X-Powered-By` and `Server` PHP version
banners for potential PHP2Shell (CVE-2026-109618 and CVE-2026-109619) exposure.
`--php2shell` is a named alias that turns on `--http-evidence` for this check. Results appear
in each HTTP endpoint's `php_cve_findings` and in the high-severity pentest hints.
The check uses the existing GET request; it does not send exploit or memory-exhaustion payloads.

```bash
./connectivity-test-zone.sh -d example.com -oj -he -nu
./connectivity-test-zone.sh -d example.com -oj --php2shell
```

PHP's fixed supported releases are 8.2.35, 8.3.36, 8.4.27, and 8.5.12.
Earlier releases on these branches and PHP 5.4 through 8.1 are flagged for review.
See the upstream [OOM corruption advisory](https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w)
and [stale global state advisory](https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp).
This is version-based triage, not confirmed exploit detection. Vendor backports
can produce false positives; hidden, incomplete, misleading, or prerelease banners
can produce false negatives. No finding does not establish that a server is patched.
Confirm exposure against the installed package and its vendor advisory.
There is no configuration-only fix for PHP2Shell. Each finding's recommendation
also notes the related CVE-2026-115560 vector, mitigated by
`session.upload_progress.enabled=0` until a fixed release is installed.

Keep Nuclei rules current with `nuclei -ut`; as of 2026-10-21, the installed
upstream template set v10.5.0 contains no dedicated checks for these CVEs.
The built-in banner checks run independently of Nuclei and preserve its existing coverage.

### Actionable findings

Use `--actionable` to get findings that a team can fix immediately. The other
evidence features give hints that an analyst must validate. This option gives
results from direct tests, each with remediation steps and a verification test.

```bash
./connectivity-test-zone.sh -d example.com -oj --actionable
./connectivity-test-zone.sh -d example.com -oj --actionable-intrusive
```

`--actionable` turns on `--service-version` and `--http-evidence`. For each
host with open ports, it does three things:

- It runs a second nmap scan on the open ports only, with a fixed set of NSE
  scripts from the nmap `safe` category: `ftp-anon`, `sslv2`, `ssl-dh-params`,
  `ssl-heartbleed`, `ssl-poodle`, `ssl-ccs-injection`, `smb-protocols`,
  `smb-vuln-ms17-010`, `redis-info`, `mongodb-info`, `memcached-info`, and
  `nfs-showmount`.
- It requests six sensitive paths on each reachable web endpoint: `/.git/HEAD`,
  `/.env`, `/phpinfo.php`, `/server-status`, `/actuator/env`, and
  `/wp-config.php.bak`. A path is a finding only when the status is 200 and the
  content matches the file type. The script does not keep the file content.
- It reads the evidence that the script already has: detected service names,
  TLS certificates, and HTTP responses.

`--actionable-intrusive` adds four NSE scripts that nmap puts in its
`intrusive` category. Use it only when the scope owner approved this activity.

| Script | What it does |
| --- | --- |
| `ssl-enum-ciphers` | Opens many TLS connections to list protocol versions and ciphers. |
| `ssh-auth-methods` | Starts one SSH login to read the permitted authentication methods. |
| `mysql-empty-password` | Tries one login with an empty password for `root` and for the anonymous user. |
| `smtp-open-relay` | Tries 16 sender and recipient combinations. It stops before the `DATA` command, so the server sends no mail. |

Neither option guesses passwords or sends exploit payloads.

The checks are:

| Area | Findings | Option |
| --- | --- | --- |
| Authentication | Anonymous FTP; Redis, MongoDB, or Memcached with no authentication | `--actionable` |
| Authentication | MySQL empty password; SSH password authentication | `--actionable-intrusive` |
| Clear-text protocols | Telnet; FTP with no TLS; HTTP with no redirect to HTTPS | `--actionable` |
| Network exposure | Reachable database, RDP, VNC, SMB, and NFS exports | `--actionable` |
| Missing patches | MS17-010, Heartbleed, OpenSSL CCS injection | `--actionable` |
| Missing patches | PHP2Shell and Node2Shell (version-based; `--node2shell` for the Node.js check) | `--actionable` |
| TLS | Expired certificate, SSLv2, POODLE, weak Diffie-Hellman parameters | `--actionable` |
| TLS | TLS 1.0, TLS 1.1, SSLv3, and weak ciphers | `--actionable-intrusive` |
| Mail | SMTP open relay | `--actionable-intrusive` |
| Web | Six exposed sensitive files | `--actionable` |
| SMB | SMB version 1 enabled | `--actionable` |

Each finding has a `confidence` value:

- `confirmed`: a direct test gave the result. The finding needs no more
  validation before the fix.
- `version-based`: the result comes from a version banner. Confirm the installed
  version on the host first. Vendor backports can cause a false result.

Exposure findings use the service name that nmap detects, not the port number.
They show what the scan source can reach. A scan from inside the network shows
internal exposure, not internet exposure.

No finding does not show that a host is safe. The option does not log in, does
not test application logic, and checks only the items in the table. A firewall,
a WAF, or a scan timeout can hide a result.

### VPN exposure checks

PPTP (TCP 1723) is in the default port list. Use `--vpn` to also probe UDP 500
(IKE), 1701 (L2TP), and 4500 (IPsec NAT-T). `--vpn` adds TCP 1723 when a custom
`--ports` list omits it, and requires root because nmap UDP scans use raw sockets.

```bash
sudo ./connectivity-test-zone.sh -d example.com -oj -sv --vpn
```

UDP results are stored in each target's `vpn.udp_ports`, separate from the
TCP-only `ports`, `services`, and `connected` fields. Scan problems are listed in
`vpn.errors`. Read the `state` values as follows:

- `open`: the service replied. Only this state adds a prioritization hint.
- `open|filtered`: no reply. The port may be open or silently firewalled, so this
  is inconclusive.
- `closed` or `filtered`: nmap received an ICMP unreachable response.

Many L2TP/IPsec servers accept L2TP only inside the IPsec tunnel, so UDP 1701 may
not reply even when L2TP is in use. A reply on UDP 500 or 4500 indicates IPsec,
but does not prove L2TP. An open TCP 1723 does not test GRE (IP protocol 47),
which PPTP also needs. `--service-version` and `--nse` also apply to the UDP scan.

### Service and HTTP evidence

Use `--service-version` or `-sv` to add nmap service/version evidence with
`-sV --version-light`. The selected port list is preserved, unresolved hosts are
still skipped, and each result gets a `services` array keyed by open port.

Use `--nse` to run nmap NSE scripts. The default script set is `default,safe`.
Use `--nse-scripts "default,safe"` to override the set explicitly. Do not use
intrusive, brute, dos, or vuln script categories unless the scope owner has
explicitly authorized that activity.

Use `--http-evidence` or `-he` to perform a conservative GET request against
discovered HTTP/HTTPS endpoints. The script records reachability, status code,
final URL, page title, selected headers, and request errors. `--http-timeout 10`
controls the per-request timeout. HTTP status codes such as 401, 403, and 404
are treated as reachable responses, not script failures.

HTTP evidence automatically includes an advisory security header assessment.
The score is a convenience signal for reporting workflow triage only; it is not
an industry standard, certification, or proof of vulnerability. Missing or weak
headers are reported as hardening opportunities requiring analyst review.

Use `--nuclei` or `-nu` to run `nuclei` against discovered HTTP/HTTPS endpoints.
The default severities are `info,low,medium,high,critical`; override them with
`--nuclei-severities`. Use `--nuclei-templates ./templates` to point at a
specific template path. Nuclei findings are hypotheses and may be false
positives; validate them manually before reporting.

Use `--zap` or `-zap` to run OWASP ZAP baseline scans through Docker against
discovered HTTP/HTTPS endpoints. This uses the ZAP Docker packaged baseline
scan, which spiders briefly and waits for passive scanning. It does not perform
active attacks. ZAP findings are passive scanner observations and may be false
positives; validate them manually before reporting.

Useful ZAP controls:

```console
./connectivity-test-zone.sh -d example.com -oj -sv -he -zap
./connectivity-test-zone.sh -d example.com -oj -sv -he -zap \
  --zap-max-endpoints 3
./connectivity-test-zone.sh -d example.com -oj -sv -he -zap \
  --zap-spider-minutes 2
```

Use `--rate-delay 1` to add a delay between optional request-oriented checks.
This can reduce burstiness on large target sets.

Sample evidence commands:

```console
./connectivity-test-zone.sh -d example.com -oj -sv -he
./connectivity-test-zone.sh -d example.com -oj -sv --nse --nse-scripts "default,safe"
./connectivity-test-zone.sh -d example.com -oj -sv -he -nu
./connectivity-test-zone.sh -d example.com -oj -sv -he -nu -zap
```

Sample HTTP evidence excerpt:

```json
{
  "http": {
    "checked": true,
    "endpoints": [
      {
        "url": "https://api.example.com",
        "port": 443,
        "reachable": true,
        "status_code": 200,
        "final_url": "https://api.example.com/login",
        "title": "Login",
        "server": "nginx",
        "headers": {
          "strict-transport-security": "max-age=31536000",
          "content-security-policy": null,
          "x-frame-options": "DENY",
          "x-content-type-options": "nosniff",
          "referrer-policy": "same-origin",
          "x-powered-by": null
        },
        "security_header_summary": {
          "score": 8,
          "max_score": 12,
          "rating": "Good",
          "missing_headers": ["Content-Security-Policy", "Permissions-Policy"]
        }
      }
    ]
  }
}
```

## Permissions

The script uses `nmap -sS` when run as root and `nmap -sT` otherwise. `--vpn`
adds an `nmap -sU` scan and exits with an error when not run as root.

## Output

Each result includes `services`. Without `--service-version`, this contains the
basic service names nmap infers from the selected ports when available. With
`--service-version`, entries may also include `product`, `version`,
`extrainfo`, `tunnel`, and nmap confidence values. NSE port script output is
stored in the target-level `nse` array and, when associated with a service, on
that service entry as `nse`. Host-level NSE scripts are stored in `host_nse`.

Each result includes `tls_certificates`. The script attempts a direct TLS
handshake against every open port found by `nmap`, accepts untrusted/self-signed
certificates for inventory purposes, and deduplicates identical certificates by
thumbprint. Each certificate object contains `ports`, `issuer`, `subject`,
`subject_alternative_names`, `unrelated_subject_alternative_names`,
`thumbprint`, `expiration`, `expired`,
`expires_soon`, and `days_until_expiration`.

`ports` lists every open port where that certificate was observed.
`subject_alternative_names` lists the DNS names from the certificate's Subject
Alternative Name extension.

`unrelated_subject_alternative_names` lists the names from that list that are
not inside a supplied DNS zone. A name is related when it is equal to a supplied
domain or is a subdomain of one. For a wildcard name such as `*.example.net`,
the script compares `example.net`. With `--domains-file`, a name inside any
supplied domain is related. Each certificate with unrelated names also gets a
low-severity `tls` entry in `prioritization_hints`. An unrelated name is not a
vulnerability. It can show a shared certificate, a hosting or CDN provider, a
related organization, or a wrong certificate on the service, so confirm who
owns each name.

`thumbprint` is the SHA-256 digest of the DER-encoded certificate, rendered as
uppercase hexadecimal. `expiration` is rendered in UTC as a readable string such
as `December 15, 2026 at 11:59:59 PM UTC`. `expired` is `true` when the
certificate expiration timestamp is earlier than the scan time.

If a target does not resolve, has no open ports, or none of its open ports accept
a TLS handshake, `tls_certificates` is an empty array.

Each result includes `http`. When `--http-evidence` is not used, `http.checked`
is `false` and `http.endpoints` is empty. When enabled, endpoint entries contain
request evidence, selected response headers, `security_headers`,
`security_header_summary`, and `security_header_findings`. These findings are
advisory hardening observations and should not be treated as confirmed
vulnerabilities solely because a header is absent.

Each result includes `waf`. When `--waf` is not used, `waf.checked` is `false`
and `waf.endpoints` is empty. When `--waf` is used, the script checks open ports
that commonly serve HTTP or HTTPS, records each checked endpoint URL, and sets
`waf.detected` to `true` if `wafw00f` detects a WAF. If `wafw00f` detects a WAF
and reports both a WAF name and manufacturer, products are rendered as
`Name (Manufacturer)`, such as `Cloudfront (Amazon)`. If `wafw00f` detects a WAF
but does not identify a product, the script uses the endpoint's HTTP `Server`
response header as a product fallback when that header is available, otherwise
it records `unknown`. Endpoint entries with `checked: false` are inconclusive
rather than a negative WAF result. Endpoint `url` values include the scheme and
hostname; the `port` field carries the port number.

When `--ipinfo` is used with `IPINFO_API_KEY` set, resolved targets may include
an `ipinfo` object with the response returned by the ipinfo.io Lite API, such as
`ip`, `asn`, `as_name`, `as_domain`, `country_code`, `country`,
`continent_code`, and `continent`. If the key is missing, the field is omitted.

When `--whois` is used, single-domain runs include a top-level `registration`
object. File-based runs with more than one domain include a top-level
`registrations` object keyed by domain. RDAP values are used first, registry
WHOIS values fill missing fields, and referred registrar WHOIS values replace
earlier values when available. The registration object contains
`registrar_whois_server`, `registrar_url`, `updated_date`, `creation_date`,
`expiration_date`, `registrar`, `registrant_name`, `registrant_organization`,
`registrant_street`, `registrant_city`, `registrant_state_province`,
`registrant_postal_code`, `registrant_country`, and `registrant_phone`. Missing
or redacted values are represented as `null`.

Top-level `nuclei` contains `checked`, `severities`, normalized `findings`, and
`errors`. The full raw nuclei JSON object is preserved under each finding's
`raw` field.

Top-level `zap` contains `checked`, baseline scan settings, per-endpoint
`findings`, and `errors`. Each endpoint finding includes normalized passive
alerts and preserves each raw ZAP alert under `raw`.

Top-level `prioritization_hints` contains report-friendly observations such as
externally reachable administrative services, HTTP security header hardening
opportunities, TLS certificate expiration concerns, nuclei/ZAP findings that
require validation, and service version evidence that may need patch validation.

Top-level `actionable_findings` contains `checked`, `intrusive_checks`,
`summary`, and `findings`. Without `--actionable`, `checked` is `false` and
`findings` is empty. Findings are in severity order and have identifiers such
as `A-001`. Each finding has `check`, `severity`, `priority` (`P1` to `P4`),
`category`, `title`, `target`, `ipaddress`, `port`, `confidence`, `impact`,
`evidence`, `cves`, and `remediation` with `steps` and `verification`.
`summary.fix_first` lists the critical and high findings with the first
remediation step of each.

Top-level `tool_metadata` contains `schema_version`, enabled features, selected
option values, and safety notes for downstream report agents.

Console JSON is colorized through `jq -C`. Saved JSON is plain valid JSON.

Single-domain runs include a top-level `domain` string. File-based runs with
more than one domain include a top-level `domains` array.

If `--outjson` is present, the script saves `connectivity-results.json`.
If `--outdir` is also provided, the JSON file is saved in that directory.
If `--outjson` is present without `--outdir`, the JSON file is saved in the
current directory.

If `--outjson` is not present, the script does not create persistent output
files or directories.

## Temporary files

Temporary files are created in a `mktemp -d` workdir and removed automatically
on exit. Persistent JSON is only written when `--outjson` is used.

The script does not leave persistent `.nmap`, `.gnmap`, or `.xml` files behind.

## Development checks

```bash
bash -n connectivity-test-zone.sh
shellcheck connectivity-test-zone.sh
shfmt -d connectivity-test-zone.sh
```

The script also contains embedded Python heredocs. Extract them before running
Python linting and syntax checks:

```bash
awk '
  /<<'\''PY'\''/ { count++; flag=1; next }
  /^PY$/ { flag=0; next }
  flag {
    print > ("/tmp/connectivity-test-zone-embedded-" count ".py")
  }
' connectivity-test-zone.sh
ruff check /tmp/connectivity-test-zone-embedded-*.py
ruff format --check /tmp/connectivity-test-zone-embedded-*.py
python3 -m py_compile /tmp/connectivity-test-zone-embedded-*.py
```

## Node2Shell banner assessment

Use `--node2shell` to collect HTTP evidence and assess CVE-2026-111497 from
explicit Node.js runtime banners:

```bash
./connectivity-test-zone.sh -df domains.txt --node2shell -p 80,443 -oj -od results/node2shell
```

Each responding endpoint includes a `node2shell` assessment and evidence. Node.js
22 before 22.23.4, 24 before 24.22.1, and 26 before 26.12.1 are flagged as
`potentially_affected`. End-of-life release lines through 25 are also flagged,
with `end_of_life` in their version evidence, following the Node.js advisory's
policy for unsupported releases. Unknown future branches remain unmapped.
An explicit fixed version gives `patched_version_indicated`. Framework banners
such as Express give `runtime_version_unknown`; absent indicators give
`inconclusive`. Unreachable endpoints have `checked: false`.

The assessment sends ordinary GET requests and restricts redirects to supplied
domains. It does not send malformed Brotli data or confirm exploitability.
Response compression does not prove incoming Brotli decompression. Banners can
be stale or spoofed, vendor backports may exist, and proxies may hide origins.
Verify runtime inventory and untrusted decompression paths for confirmation.
See the [Node.js October 2026 security advisory](https://nodejs.org/en/blog/vulnerability/october-2026-security-releases).

## NemesIIS exposure assessment

Use `--nemesiis` to collect HTTP evidence and assess exposure to NemesIIS
(CVE-2026-142748), an unauthenticated ASP.NET-on-.NET-Framework RCE under IIS:

```bash
./connectivity-test-zone.sh -df domains.txt --nemesiis -p 80,443,8080,8443 -oj -od results/nemesiis
```

Each responding endpoint includes a `nemesiis` assessment and evidence. The
check is **passive**: it reads banners and Set-Cookie names only (cookie values
are never retained) and sends no exploit payload. An endpoint is flagged
`potentially_exposed` when it shows a classic ASP.NET (.NET Framework) indicator
— an `X-AspNet-Version` or `X-AspNetMvc-Version` header, `X-Powered-By: ASP.NET`,
or an `ASP.NET_SessionId`/`.ASPXAUTH`/`.ASPXANONYMOUS` cookie — since those are
the affected platform; a `potentially_exposed` endpoint also raises a
high-severity pentest hint. A `Microsoft-IIS` server header with no ASP.NET
marker gives `iis_aspnet_enablement_unknown` (IIS alone does not confirm ASP.NET
is enabled). Anything else, including ASP.NET Core / Kestrel (not affected),
gives `not_indicated`. Unreachable endpoints have `checked: false`.

**This does not confirm the vulnerability or the patch state, and it cannot.**
NemesIIS has no published safe, remote patched-vs-unpatched test: the only
public "detection" templates execute code in the IIS worker process (the same
payload being mass-exploited) and are deliberately not used here. The
vulnerability's preconditions and patch level are not observable from banners,
which may also be stale, stripped, or spoofed. Treat a `potentially_exposed`
result as a lead and confirm on the host: check the installed .NET Framework
build against the December 2026 fixed builds (ASP.NET Core and .NET 5+ are not
affected). See the
[CERT-EU advisory 2026-024](https://cert.europa.eu/publications/security-advisories/2026-024).

## Optimizely detection

The templates in `templates/optimizely/` show current Optimizely Web
Experimentation use. They do not show what a site served on November 16, 2026.
The headless template finds tags that Google Tag Manager adds; the static
template does not execute JavaScript and cannot find those dynamically added tags.

```bash
connectivity-test-zone.sh -df domains.txt -oj -nu --nuclei-headless --nuclei-templates templates/optimizely/
```

`--nuclei-headless` enables Nuclei and passes `-headless`. Install Chromium or
Google Chrome first. Browser scans wait for page load and five additional seconds;
the wrapper increases the scan timeout in this mode. Without the option, existing
Nuclei behavior is unchanged. These checks are separate from `--http-evidence`.

`optimizely-static` and `optimizely-headless` report informational inventory.
`optimizely-self-hosted` reports a possible self-hosted deployment when
`window.optimizely` exists without either official CDN in the script URLs.
The static template extracts project IDs from `/js/<digits>.js` snippet URLs.

Separate high-severity templates (`optimizely-static-indicators` and
`optimizely-headless-indicators`) check the supplied November 2026 indicators:
`1688360.cc` and `webshell.lol`. The headless check also flags `.icu` hosts in
script URLs or observed resource requests and extracts script/request URLs.
A `.icu` host alone does not establish compromise. Browser collection is limited
to the current page and observation window; consent gates, delayed loads, frames,
and failed resource loads may limit visibility.

All matches remain hypotheses requiring validation. Indicator matches receive
high-priority hints; Optimizely use receives inventory hints and does not imply a
vulnerability. Review captured evidence and deployment history to validate any
relationship to the reported incident.

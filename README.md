<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=700&size=30&pause=1000&color=FF6B35&center=true&vCenter=true&width=700&lines=Bug+Bounty+Thinks+%F0%9F%90%9B;Labs+%7C+Tools+%7C+Methodology;Hunt+Smart.+Think+Deep.+Break+Things." alt="Typing SVG" />

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge)](LICENSE)
[![HackTheBox](https://img.shields.io/badge/HackTheBox-Hunter-9FEF00?style=for-the-badge&logo=hackthebox&logoColor=white)](https://hackthebox.com)
[![BugBounty](https://img.shields.io/badge/Bug%20Bounty-Active-red?style=for-the-badge&logo=bugcrowd&logoColor=white)]()
[![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)]()
[![Shell](https://img.shields.io/badge/Shell-Bash%2FZsh-4EAA25?style=for-the-badge&logo=gnu-bash&logoColor=white)]()

> **A curated collection of bug bounty labs, custom recon tools, exploitation scripts and methodology notes.**
> Built for hands-on practice and real-world hunting.

</div>

---

## Table of Contents

- [About](#-about)
- [Repository Structure](#-repository-structure)
- [Tools & Labs](#-tools--labs)
- [Methodology](#-methodology)
- [Getting Started](#-getting-started)
- [Platforms](#-platforms)
- [Legal Disclaimer](#-legal-disclaimer)
- [License](#-license)

---

## About

**Bug_bounty_Thinks** is a personal knowledge base and toolkit for bug bounty hunting. It combines:

- **Labs** — hands-on practice environments and CTF-style challenges
- **Tools** — custom Python/Shell scripts for recon, enumeration and exploitation
- **Methodology Notes** — structured hunting flows for web, API and network targets
- **Writeups** — documented findings and techniques from real programs

This repository is constantly evolving as new techniques are studied and new tools are developed.

---

## Repository Structure

```
Bug_bounty_Thinks/
├── tools/                  # Custom scripts and automation
│   ├── recon/              # Subdomain, URL and asset discovery
│   ├── fuzzing/            # Parameter and directory fuzzing helpers
│   ├── exploitation/       # PoC scripts for common vulnerabilities
│   └── utils/              # Misc helpers and one-liners
├── labs/                   # Practice environments and write-ups
│   ├── web/                # XSS, SQLi, SSRF, IDOR, etc.
│   ├── api/                # REST/GraphQL API security labs
│   └── network/            # Port scanning and service exploitation
├── methodology/            # Hunt flows and checklists
├── wordlists/              # Custom wordlists for fuzzing
└── writeups/               # Bug reports and disclosed findings
```

---

## Tools & Labs

| Name | Type | Description | Language |
|------|------|-------------|----------|
| `recon.py` | Tool | Passive + active subdomain pipeline | Python |
| `tools/fuzzing/xss_hunter.sh` | Tool | XSS parameter scanner with payload-based reflection checks | Bash |
| `api_fuzz.py` | Tool | REST API endpoint fuzzer | Python |
| `sqli_check.py` | Tool | Basic SQLi detection helper | Python |
| `web_labs/` | Labs | XSS, SQLi, SSRF, IDOR challenges | - |
| `api_labs/` | Labs | GraphQL introspection & auth bypass | - |

> More tools and labs are added continuously.

### Quick Tool Usage

```bash
chmod +x tools/fuzzing/xss_hunter.sh
./tools/fuzzing/xss_hunter.sh -u "https://target.tld/search?q=test&lang=en" -v
```


---

## Methodology

### Recon Flow

```
[Target Scope]
      |
      v
[Passive Recon]  -->  subfinder, amass, crt.sh, wayback
      |
      v
[Active Recon]   -->  httpx, naabu, nmap, ffuf
      |
      v
[Fingerprinting] -->  wappalyzer, whatweb, nuclei templates
      |
      v
[Exploitation]   -->  manual testing + custom PoC scripts
      |
      v
[Report]         -->  structured write-up + CVSS scoring
```

### Vulnerability Checklist

- [ ] Broken Authentication & Session Management
- [ ] IDOR / Broken Object Level Authorization
- [ ] XSS (Reflected, Stored, DOM)
- [ ] SQL Injection
- [ ] SSRF / SSTI
- [ ] Open Redirect
- [ ] Subdomain Takeover
- [ ] API Key Exposure
- [ ] Rate Limiting Bypass
- [ ] Business Logic Flaws

---

## Getting Started

```bash
# Clone the repository
git clone https://github.com/4ndr4d3/Bug_bounty_Thinks.git
cd Bug_bounty_Thinks

# Install Python dependencies (if any)
pip3 install -r requirements.txt

# Run a tool
python3 tools/recon/recon.py --domain example.com
```

---

## Platforms

Programs and platforms used for practice and hunting:

| Platform | Focus |
|----------|-------|
| [HackTheBox](https://hackthebox.com) | Labs & CTF |
| [Bugcrowd](https://bugcrowd.com) | Bug Bounty |
| [HackerOne](https://hackerone.com) | Bug Bounty |
| [PortSwigger Web Academy](https://portswigger.net/web-security) | Web Vuln Labs |
| [TryHackMe](https://tryhackme.com) | Guided Labs |

---

## Legal Disclaimer

> [!WARNING]
> **This repository is strictly for educational purposes and authorized security testing.**
> Never use any tool or technique from this repository against systems you do not have explicit written permission to test.
> The author is not responsible for any misuse of the content provided here.

---

## License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

---

<div align="center">

Made with by [4ndr4d3](https://github.com/4ndr4d3) | Happy Hunting

</div>

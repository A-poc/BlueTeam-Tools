---
name: "freq"
url: "https://github.com/MarkBaggett/freq"
tagline: "Domain generation algorithm malware detection"
order: 7
added: 2023-02-10
---

Adversaries attempt to bypass signature based/pattern matching/blacklist techniques by introducing random: filenames, service names, workstation names, domains, hostnames, SSL cert subjects and issuer subjects, etc.

Freq is a python API designed by Mark Baggett to handle mass entropy testing. It was designed to be used in conjunction with a SIEM solutions but can work with anything that can submit a web request.

The tool uses frequency tables that map how likely one character will follow another

**Install:** 

```bash
git clone https://github.com/MarkBaggett/freq
cd freq
```

**Usage:** 

```bash
# Running freq_server.py on port 10004 and using a frequency table of /opt/freq/dns.freq
/usr/bin/python /opt/freq/freq_server.py 10004 /opt/freq/dns.freq
```

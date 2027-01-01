---
name: "NRD Lookup Table"
url: "https://domainkits.com/download/nrd-lookup-table"
tagline: "Offline check for newly registered domains, updated hourly"
added: 2027-01-01
---

A free lookup table of domains registered in the last 7, 30 or 60 days, updated every hour. A small Python script checks names from a file or stdin and prints the newly registered ones. Checks run offline, so the domains from your case stay on your machine. No account needed.

**Install:**

```bash
curl -O https://raw.githubusercontent.com/domainkits/nrd-lookup-table/main/tests/nrd_check.py
```

**Usage:**

```bash
python3 nrd_check.py -f domains.txt
python3 nrd_check.py --days 7 -f domains.txt
```

![image](https://github.com/user-attachments/assets/f460a489-9a58-475c-9e69-4936c1a6454d)

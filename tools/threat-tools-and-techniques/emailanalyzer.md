---
name: "EmailAnalyzer"
url: "https://github.com/keraattin/EmailAnalyzer"
tagline: "Suspicious emails analyser"
order: 9
added: 2023-02-10
---

With EmailAnalyzer you can able to analyze your suspicious emails. You can extract headers, links and hashes from the .eml file

**Install:** 

```bash
git clone https://github.com/keraattin/EmailAnalyzer
cd EmailAnalyzer
```

**Usage:** 

```bash
# View headers in eml file
python3 email-analyzer.py -f <eml file> --headers

# Get hashes 
python3 email-analyzer.py -f <eml file> --digests

# Get links
python3 email-analyzer.py -f <eml file> --links

# Get attachments
python3 email-analyzer.py -f <eml file> --attachments
```

![image](https://user-images.githubusercontent.com/100603074/218200574-d9917b8c-433b-4bab-8db0-b6628b0d9424.png)

*Text used from https://github.com/keraattin/EmailAnalyzer*

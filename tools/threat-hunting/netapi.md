---
name: "NetAPI"
url: "https://netapi.com/"
tagline: "Look up a domain or IP and pivot to every other domain on the same server"
added: 2026-12-30
---

NetAPI is a domain intelligence service for pivoting from one indicator to the infrastructure around it. A domain lookup shows the registrar, registration and expiry dates, nameservers, server IP and network, and whether the domain is on the current list of phishing and malware domains. An IP lookup lists the other domains on the address, counts its neighbors in the /24 and shows whether the address attacked the NetAPI honeypot sensors in the last 48 hours.

The lookups on the site and both threat lists need no account. Daily lists of all registered domains in 1,500+ TLDs, including the ones registered in the last 24 hours, are part of the paid plans.

**Usage:**

```bash
# Is an IP or a domain on the current threat lists? No key needed
curl "https://netapi.com/api-json/?method=compromised-check&value=198.51.100.77"

# IPs that attacked the sensors in the last 48 hours
curl -O https://netapi.com/api2/netapi-compromised-ips.txt

# Current phishing and malware domains
curl -O https://netapi.com/api2/netapi-compromised-domains.txt
```

![image](https://github.com/user-attachments/assets/ca28a7dd-ff37-41be-ac99-7b58ab57a7cd)

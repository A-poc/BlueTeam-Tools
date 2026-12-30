---
name: "PersistenceSniper"
url: "https://github.com/last-byte/PersistenceSniper"
tagline: "Find implants on Windows machines"
order: 12
added: 2026-07-10
---

PersistenceSniper is a Powershell module that can be used by Blue Teams, Incident Responders and System Administrators to hunt persistences implanted in Windows machines.

PersistenceSniper is able to detect a wide range of persistence techniques, the full list of which can be found [here](https://github.com/last-byte/PersistenceSniper/wiki/3-%E2%80%90-Detections).

**Install: (PowerShell Gallery)**

```bash
Install-Module PersistenceSniper
Import-Module PersistenceSniper
```

**Install: (GitHub)**

Download the .zip from [GitHub](https://github.com/last-byte/PersistenceSniper/releases) and move it to the machine that you want to run the tool from.

```bash
Expand-Archive -Path .\PersistenceSniper-main.zip -Destination .\
Import-Module .\PersistenceSniper-main\PersistenceSniper\PersistenceSniper.psd1
```

Full installation information can be found [here](https://github.com/last-byte/PersistenceSniper/wiki/1-%E2%80%90-Deployment).

**Usage:**

```bash
# Run all persistence hunting techniques (Verbose Mode)
Find-AllPersistence -Verbose

# Run single persistence hunting technique
Find-AllPersistence -PersistenceMethod RunAndRunOnce
```

Full usage information can be found [here](https://github.com/last-byte/PersistenceSniper/wiki/2-%E2%80%90-Usage).

![image](https://github.com/user-attachments/assets/15f722c7-f4ca-4ef8-a5a5-fb132eb2b58a)

*Image used from https://hackers-arise.com/powershell-for-dfir-part-2-finding-persistence/*

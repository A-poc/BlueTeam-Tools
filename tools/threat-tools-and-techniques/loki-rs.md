---
name: "Loki-RS"
url: "https://github.com/Neo23x0/Loki-RS"
tagline: "Fast YARA and IOC scanner"
added: 2026-12-30
added_by: "A-poc"
repo_id: 554181716
---

Loki-RS is a YARA and IOC scanner that checks files and process memory for signs of compromise. It is a rewrite of the original Loki scanner in Rust, and runs from a single binary with nothing to install on the host.

It matches YARA rules, file hashes, filename patterns and C2 indicators, using the YARA Forge core rule set by default. Results are saved as a log, JSONL and an HTML report, making it useful for quickly triaging a suspicious machine or a mounted disk image.

**Install:**

```bash
wget https://github.com/Neo23x0/Loki-RS/releases/download/v2.13.1/loki-linux-x86_64-v2.13.1.tar.gz
tar -xzvf loki-linux-x86_64-v2.13.1.tar.gz
cd loki-linux-*/

# Update the signatures
./loki-util update
```

**Usage:**

```bash
# Scan a specific folder
sudo ./loki --folder /tmp

# Scan a mounted image, skipping process memory
sudo ./loki --no-procs --folder /mnt/image

# Scan and send the logs to a remote syslog server
sudo ./loki --remote syslog-host.internal:514 --remote-proto udp
```

![image](https://github.com/user-attachments/assets/ceefd198-b0bd-4349-bf21-211507a6a24c)

*Image used from https://github.com/Neo23x0/Loki-RS*

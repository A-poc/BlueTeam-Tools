---
name: "Recover scrubbed metadata from a PDF"
url: ""
tagline: "@flakpaket"
order: 5
added: 2026-07-10
---

![image](https://github.com/user-attachments/assets/b015158a-01c6-42fe-993c-1bf667ad5469)

**Description:** *Did you know you can recover scrubbed metadata from a PDF that wasn't scrubbed properly? The changes are incremental, and the history is stored in the PDF. This command removes the "updates" to the PDF metadata:*

`exiftool -PDF-update:all= file.pdf`

**Credit:** [Jon Gorenflo](https://twitter.com/flakpaket)

**Link:** [Twitter](https://twitter.com/securityinbits/status/1628364983661694976)

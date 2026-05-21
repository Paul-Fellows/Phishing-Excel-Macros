# SOC146 - Phishing Mail Detected - Excel 4.0 Macros

**Analyst:** Paul Fellows
**Platform:** LetsDefend (HTB)
**Alert ID:** 93
**Date:** Jun 13, 2021
**Verdict:** True Positive
**Status:** Closed, escalated to IR

---

## Summary

A phishing email reached an internal user (Lars) carrying a password-protected ZIP. The user extracted it and opened the embedded Excel file, which fired Excel 4.0 macros that reached out to two foreign domains to stage DLL payloads. The host was contained on triage, IOCs were logged, and the case was escalated.

---

## 1. Alert Overview

Pulled this off the queue and right out the gate it flagged as a phishing mail tied to Excel 4.0 macros.

![Alert overview](images/01-alert-overview.png)

| Field | Value |
|---|---|
| Event Time | Jun 13, 2021, 02:13 PM |
| Rule | SOC146 - Phishing Mail Detected - Excel 4.0 Macros |
| SMTP Address | 24.213.228.54 |
| Source Address | trenton@tritowncomputers.com |
| Destination Address | lars@letsdefend.io |
| Subject | RE: Meeting Notes |
| Device Action | Allowed |

The "RE:" in the subject was the first thing that caught my eye. Classic spoofed reply trick to make it look like part of an existing thread. Combine that with macros in the payload and the device action being Allowed, this needed a full workup.

---

## 2. Email Parsing

Before going deeper I ran the standard parse checklist on the email itself.

![Parse email checklist](images/02-parse-email.png)

| Question | Answer |
|---|---|
| When sent | Jun 13, 2021, 02:13 PM |
| SMTP | 24.213.228.54 |
| Sender | trenton@tritowncomputers.com |
| Recipient | lars@letsdefend.io |
| Content suspicious | Yes. Generic "RE: Meeting Notes" with no real thread context |
| Attachment | Yes, password-protected ZIP |

The sender domain `tritowncomputers.com` does not appear tied to any legitimate business relationship with the recipient. Combined with the spoofed reply subject, this is a strong phishing indicator before I even look at the payload.

---

## 3. Attachment Analysis

The attachment landed in the user's Downloads folder as `11f44531fb088d31307d87b01e8eabff.zip.zip`. The doubled `.zip.zip` extension is a quirk of how it came down through email handling, and the filename itself (a raw MD5-looking hash) is already odd. Real businesses do not name attachments like that.

![Downloads folder](images/03-downloads-folder.png)

### Extracting the archive

I dropped into the terminal and unzipped the file. It was password-protected, which is a typical phishing tactic to bypass email scanners since the gateway cannot peek inside an encrypted archive. After entering the password the extraction completed clean with "Everything is Ok."

![ZIP extraction with password](images/04-zip-extraction.png)

### Archive contents

Inside the extracted folder I found three files:

![Extracted contents](images/05-extracted-contents.png)

- `iroto.dll`
- `iroto1.dll`
- `research-1646684671.xls`

Two DLLs paired with an Excel file is the giveaway. The XLS is almost certainly the macro dropper and the DLLs are the payload that the macro is meant to load or execute.

---

## 4. IOC Reputation Checks

I took hashes of the files and ran them through VirusTotal along with the destination URLs from the proxy logs.

### iroto.dll

VirusTotal flagged this DLL with **17/70 vendors** marking it malicious. Popular threat label is **trojan**, tagged with `pedll`, `overlay`, `detect-debug-environment`, and `checks-user-input`. The behavior tags (anti-debug and user input checks) line up with malware trying to avoid sandbox analysis.

![VirusTotal iroto.dll](images/06-vt-iroto-dll.png)

### Network activity from the host

Filtering the network logs for the affected host (172.16.17.57), I found two outbound HTTPS requests at 02:20 PM, both spawned by `excel.exe` with parent process `explorer.exe`:

**Request 1:**

![Network request to visionconsulting.ro](images/07-network-vision-consulting.png)

- URL: `https://nws.visionconsulting.ro/N1G1KCXA/dot.html`
- Dest: 188.213.19.81:443
- Process: excel.exe → explorer.exe
- Parent MD5: 8b88ebbb05a0e56b7dcc708498c02b3e

**Request 2:**

![Network request to royalpalm.sparkblue.lk](images/08-network-royalpalm.png)

- URL: `https://royalpalm.sparkblue.lk/vCNhYrq3Yg8/dot.html`
- Dest: 192.232.219.67:443
- Process: excel.exe → explorer.exe
- Parent MD5: 8b88ebbb05a0e56b7dcc708498c02b3e

Excel reaching out to two random foreign domains (.ro and .lk) is not behavior any normal user document does. This is the macro firing off and pulling staged payloads.

### URL reputation

I ran `https://royalpalm.sparkblue.lk/vCNhYrq3Yg8/dot.html` through VirusTotal and got **7/91 vendors flagging it as malicious**. ADMINUSLabs, ESET, Fortinet, and Kaspersky all flagged it (Malicious / Malware). Confirms the C2 / payload staging hypothesis.

![VirusTotal URL royalpalm](images/10-vt-url-royalpalm.png)

### research-1646684671.xls

The XLS itself came back **40/61 on VirusTotal**, tagged `xls` and `calls-wmi`. The `calls-wmi` tag is consistent with macro-based execution chains that abuse WMI for process spawning or persistence.

![VirusTotal XLS](images/11-vt-xls-research.png)

- MD5: `b775cd8be83696ca37b2fe00bcb40574`
- Size: 648.50 KB

### iroto1.dll

Second DLL came back **17/71 on VirusTotal**, same tag set as the first one (`pedll`, `checks-user-input`, `detect-debug-environment`, `overlay`). Almost certainly a variant or staged sibling of iroto.dll.

![VirusTotal iroto1.dll](images/12-vt-iroto1-dll.png)

- MD5: `8e6fbefcbac2a1967941fa692c82c3ca`
- Size: 434.52 KB

---

## 5. Endpoint Status and Containment

Pulled up the endpoint to confirm what we are dealing with.

![Endpoint information and containment](images/09-endpoint-contained.png)

| Field | Value |
|---|---|
| Hostname | LarsPRD |
| Domain | letsdefend.local |
| IP | 172.16.17.57 |
| OS | Windows 10 (64-bit) |
| Client/Server | Server |
| Primary User | Lars |
| Last Login | Jun 13, 2021, 02:47 PM |

Important note: this host is labeled as a Server, not a workstation. Whether that is a true server role or just how it is classed in the inventory, the impact ceiling is higher than a normal user endpoint. The processes count (16), network actions (102), and 5 entries in terminal history all line up with active post-execution behavior.

### Containment action

I toggled containment on. **Host Contained.** That cuts off C2 callbacks, lateral movement, and any further staged downloads while the investigation continues.

---

## 6. Artifacts Added to Case

Logged everything to the case file.

![Artifacts added](images/13-artifacts-added.png)

| Value | Comment | Type |
|---|---|---|
| https://nws.visionconsulting.ro/N1G1KCXA/dot.html | phishing website | URL Address |
| https://royalpalm.sparkblue.lk/vCNhYrq3Yg8/dot.html | phishing website | URL Address |
| 8b88ebbb05a0e56b7dcc708498c02b3e | iroto1.dll | MD5 Hash |
| 8b88ebbb05a0e56b7dcc708498c02b3e | iroto.dll | MD5 Hash |
| 24.213.228.54 | Sender SMTP | IP Address |
| trenton@tritowncomputers.com | phishing email address | E-mail Sender |
| tritowncomputers.com | phishing email domain | E-mail Domain |
| b775cd8be83696ca37b2fe00bcb40574 | research-1646684671.xls | MD5 Hash |

---

## 7. Verdict and Timeline

**Verdict: True Positive. Confirmed phishing with successful payload execution.**

Timeline of what happened:

1. **02:13 PM** - Phishing email lands in Lars' inbox from trenton@tritowncomputers.com with subject "RE: Meeting Notes" and a password-protected ZIP attachment.
2. **Between 02:13 and 02:20 PM** - User opens the ZIP, enters the password (likely included in the email body), extracts the contents, and opens research-1646684671.xls in Excel.
3. **02:20 PM** - Macros execute. excel.exe (spawned from explorer.exe) reaches out to two malicious URLs on .ro and .lk domains to pull or stage the iroto.dll and iroto1.dll payloads.
4. **Post-execution** - Host LarsPRD shows elevated network activity (102 network actions logged).
5. **On triage** - Host contained, IOCs logged, investigation escalated.

---

## 8. MITRE ATT&CK Mapping

| Tactic | Technique | ID |
|---|---|---|
| Initial Access | Phishing: Spearphishing Attachment | T1566.001 |
| Execution | User Execution: Malicious File | T1204.002 |
| Execution | Command and Scripting Interpreter | T1059 |
| Defense Evasion | Obfuscated Files or Information (password-protected ZIP) | T1027 |
| Command and Control | Ingress Tool Transfer (staged DLLs over HTTPS) | T1105 |

---

## 9. Recommendations

- Keep LarsPRD contained until forensic review confirms scope of compromise. Image the host for analysis before any wipe or rebuild.
- Reset Lars' credentials and any service accounts the host had access to.
- Block sender domain `tritowncomputers.com` and sender IP `24.213.228.54` at the mail gateway.
- Block destination domains `nws.visionconsulting.ro` and `royalpalm.sparkblue.lk` and their resolved IPs (188.213.19.81, 192.232.219.67) at the proxy and firewall.
- Add all DLL and XLS hashes to EDR blocklist.
- Sweep the environment for any other hosts that resolved or connected to those two destination domains in the last 30 days.
- Phishing awareness reminder to the user base, with specific callout on password-protected ZIPs from external senders.

---

## 10. Lessons and Takeaways

- Password-protected ZIPs are a known gateway-bypass tactic. When the sender provides the password in the email body, it is a major red flag worth treating as malicious by default.
- Excel 4.0 macros (XLM) remain a popular initial access vector despite their age, because they often bypass macro security settings that focus on VBA.
- Process lineage matters. `excel.exe` with parent `explorer.exe` making outbound HTTPS requests to foreign TLDs is one of the cleaner indicators of macro-driven payload retrieval.
- Always pivot from the alert to network and endpoint telemetry. The mail alert alone told us a phish came in; the proxy logs and endpoint data confirmed it actually executed.

---

**Case Closed: True Positive. Escalated to Incident Response.**

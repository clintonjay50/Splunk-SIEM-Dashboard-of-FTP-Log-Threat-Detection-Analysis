# Splunk-SIEM-Dashboard-of-FTP-Log-Threat-Detection-Analysis
An Interactive Splunk dashboard for security monitoring and log analysis to audit FTP logs and to detect unauthorized file transfers, suspicious commands, failed logins, and flags sensitive file access (/sensitive/credentials.txt), and maps anomalous source IP geolocations.
# 🛡️ Splunk FTP Threat Detection & Log Analysis Dashboard

A **Splunk Enterprise** security monitoring and threat-hunting dashboard built to analyze formatted FTP logs, detect unauthorized file transfers, monitor high-risk FTP commands, flag failed authentication attempts, and map originating IP geolocations [1.2.1].

## 📋 Overview

File Transfer Protocol (FTP) traffic often lacks encryption and can be abused for unauthorized data exfiltration, file tampering, credential harvesting, and brute-force attacks. This project ingests structured FTP connection logs into **Splunk** and uses **Search Processing Language (SPL)** queries to power a Dark-Mode security dashboard for Security Operations Center (SOC) triage [1.2.1].

### Core Capabilities
* **Executive KPI Tracking:** High-visibility single-value panels tracking total FTP events, successful transfers, failed transfers, and flagged suspicious activity [1.2.1].
* **User Activity Profiling:** Ranks top FTP accounts (`user`) by event count and percentage share to surface anomalous service or privileged account behavior [1.2.1].
* **Command Execution Auditing:** Tracks the most frequently executed FTP commands (`DELE`, `MKD`, `STOR`, `RETR`, `RNTO`, etc.) to detect destructive actions or unauthorized uploads [1.2.1].
* **Suspicious File Transfers Triage Table:** Paginated event table highlighting timestamps (`ts`), usernames (`user`), source IPs (`id.orig_h`), executed commands (`command`), target paths (`arg`), and server response codes (`reply_msg`) [1.2.1].
* **Geographic Access Mapping:** Uses Splunk's `iplocation` and `geostats` commands to plot originating IP addresses (`id.orig_h`) across a global cluster map [1.2.1].

## 📊 Dashboard Analysis & Key Findings

Based on the **All time** dataset of **1,200 FTP log events** captured in the dashboard (`FTP Log Dashboard Analysis Project Copy`), the analysis reveals the following security posture metrics [1.2.1]:

### 1. Summary KPIs
| KPI Metric | Count | Share of Total | Security Implication |
| :--- | :---: | :---: | :--- |
| **Total Events** | `1,200` | `100.0%` | Baseline FTP session and command volume inspected [1.2.1] |
| **Total Successful Transfers** | `736` | `61.3%` | Completed FTP operations and authenticated sessions [1.2.1] |
| **Total Failed Transfers** | `464` | `38.7%` | Rejected commands, permission denials (`550`), or login failures (`530`) [1.2.1] |
| **Total Suspicious Activity** | `320` | `26.7%` | Events flagged for sensitive file access, anonymous abuse, or anomalies [1.2.1] |

### 2. Top FTP Users (`user`) Breakdown
Service accounts, privileged identities, and default test users accounted for the highest activity volumes [1.2.1]:
* `svc_ftp` — **108 events** (`9.00%`) [1.2.1]
* `archive_user` — **107 events** (`8.92%`) [1.2.1]
* `backup_svc` — **105 events** (`8.75%`) [1.2.1]
* `upload_bot` — **103 events** (`8.58%`) [1.2.1]
* `admin` — **103 events** (`8.58%`) [1.2.1]
* `root` — **102 events** (`8.50%`) [1.2.1]
* `john.doe` — **99 events** (`8.25%`) [1.2.1]
* `data_sync` — **98 events** (`8.17%`) [1.2.1]
* `webmaster` — **96 events** (`8.00%`) [1.2.1]
* `test` — **96 events** (`8.00%`) [1.2.1]

### 3. Most Used FTP Commands (`command`)
File deletion, directory creation, and file upload commands topped the command distribution [1.2.1]:
* `DELE` (Delete file) — **104 events** (`8.67%`) [1.2.1]
* `MKD` (Make directory) — **102 events** (`8.50%`) [1.2.1]
* `STOR` (Upload/store file) — **98 events** (`8.17%`) [1.2.1]
* `CWD` (Change working directory) — **98 events** (`8.17%`) [1.2.1]
* `USER` (Authentication username) — **96 events** (`8.00%`) [1.2.1]
* `RETR` (Download/retrieve file) — **95 events** (`7.92%`) [1.2.1]
* `LIST` (List directory contents) — **95 events** (`7.92%`) [1.2.1]
* `QUIT` (Terminate session) — **94 events** (`7.83%`) [1.2.1]
* `RNTO` (Rename to) — **93 events** (`7.75%`) [1.2.1]
* `RNFR` (Rename from) — **89 events** (`7.42%`) [1.2.1]

### 4. Notable Suspicious File Transfers & Threat Indicators
Inspecting the **Suspicious File Transfers** triage table reveals high-severity activity targeting sensitive directories and production scripts [1.2.1]:
* **Unauthorized Sensitive File Upload (`STOR`):**
  * **Timestamp (`ts`):** `2025-04-24T15:09:15.000000Z` [1.2.1]
  * **User (`user`):** `webmaster` [1.2.1]
  * **Source IP (`id.orig_h`):** `10.0.0.100` [1.2.1]
  * **Command & Path (`arg`):** `STOR /sensitive/credentials.txt` [1.2.1]
  * **Server Reply (`reply_msg`):** `230 User logged in` [1.2.1]
* **Privileged Reconnaissance on Sensitive Files (`LIST`):**
  * **Timestamp (`ts`):** `2025-04-24T15:08:57.000000Z` [1.2.1]
  * **User (`user`):** `root` [1.2.1]
  * **Source IP (`id.orig_h`):** `172.16.5.88` [1.2.1]
  * **Command & Path (`arg`):** `LIST /sensitive/credentials.txt` [1.2.1]
  * **Server Reply (`reply_msg`):** `550 Permission denied` [1.2.1]
* **Anonymous Deployment Script Tampering (`RNTO`):**
  * **Timestamp (`ts`):** `2025-04-24T15:08:40.000000Z` [1.2.1]
  * **User (`user`):** `anonymous` [1.2.1]
  * **Source IP (`id.orig_h`):** `192.168.1.50` [1.2.1]
  * **Command & Path (`arg`):** `RNTO /scripts/deploy.sh` [1.2.1]
  * **Server Reply (`reply_msg`):** `530 Login incorrect` [1.2.1]

### 5. FTP Access Geo-Location
The **FTP Access Geo Location** map aggregates source IP coordinates globally—highlighting concentrated activity clusters across **North America, Europe, and Asia-Pacific**—to help analysts spot unexpected external connections [1.2.1].

## Recommended SOC Mitigations

• Decommission Plaintext FTP: Migrate file transfers to SFTP or FTPS to prevent credential sniffing (USER / PASS).
• Disable Anonymous & Root Logins: Block anonymous access and prohibit direct root FTP authentication across all servers.
• Restrict Sensitive Directory Permissions: Enforce strict ACLs and file integrity monitoring on paths containing credentials (/sensitive/credentials.txt) and deployment scripts (/scripts/deploy.sh).
• Alert on Destructive & Upload Commands: Trigger real-time Splunk alerts when DELE, STOR, or RNTO commands target production or sensitive directories.

## 🔍 Splunk SPL Queries Used

Below are representative Splunk SPL queries powering each dashboard visualization:

### KPI Single Value Panels
```splunk

Total Events: index="ftp_json_log" | stats count
Succesful Transfers index="ftp_json_log" success=true | dedup uid | stats count
Failed Login: index="ftp_json_log" success=false | dedup uid | stats countindex=ftp_logs
Suspicious Activities: index=ftp_json_log" classification="suspicious" | stats count| stats count AS "Total Events",
Top User: index="ftp_json_log" | top user 
Top Most Used Commands: index="ftp_json_log" | top command
Suspicious File transfers: index="ftp_json_log" classification="Suspicious" | table ts, user, id.orig_h, command, arg, reply_msg
FTP File Access Geo-Location: index="ftp_json_log" | iplocation id.orig_h | stats count by Country City lat lon | geostats latfield=lat longfield=lon count

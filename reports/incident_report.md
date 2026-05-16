# Incident Report — Firewall Log Analysis

## Incident Summary

A review of UFW firewall logs identified multiple suspicious connection attempts against a Linux server hosting public web services.

The activity included:

- suspected port scanning
- repeated SSH connection attempts
- targeting of sensitive services
- internal network scanning behavior

Most suspicious traffic originated from external IP addresses and was successfully blocked by the firewall.

No direct evidence of successful compromise was identified from the firewall logs alone.

---

# Incident Details

| Category | Details |
|---|---|
| Incident Type | Network Reconnaissance / Connection Flooding |
| Detection Source | UFW Firewall Logs |
| Affected System | Linux Web Server |
| Log Source | `logs/firewall_log.log` |
| Severity | Medium |
| Status | Contained |

---

# Key Findings

## 1. Suspected Port Scanning Activity

Multiple IP addresses attempted connections to several ports within short time periods.

### External IP — 198.51.100.7

Targeted ports:

- 21 FTP
- 22 SSH
- 23 Telnet
- 25 SMTP
- 110 POP3
- 3306 MySQL

### Assessment

This behavior is consistent with reconnaissance or automated port scanning targeting sensitive services.

All requests were blocked by the firewall.

---

## Internal IP — 10.10.10.5

Targeted ports:

- 21 FTP
- 22 SSH
- 25 SMTP
- 445 SMB

### Assessment

This activity originated from an internal IP address.

Possible explanations include:

- compromised internal endpoint
- unauthorized scanning activity
- lateral movement attempts

Further investigation is recommended.

---

## External IP — 91.219.236.222

Targeted ports:

- 135 MS RPC
- 139 NetBIOS
- 445 SMB

### Assessment

The traffic targeted sensitive Windows networking services commonly associated with exploitation and lateral movement activity.

All requests were blocked.

---

## External IP — 185.220.101.1

Targeted ports:

- 3389 RDP
- 5900 VNC
- 8080 Alternate HTTP

### Assessment

This activity appears consistent with remote-access reconnaissance attempts.

All requests were blocked.

---

# 2. Repeated SSH Connection Attempts

## External IP — 45.33.32.1

Detected behavior:

- repeated SYN requests to port 22 SSH

### Assessment

Possible indicators include:

- SSH flooding
- automated probing
- brute-force preparation

All requests were blocked.

---

## External IP — 203.0.113.200

Detected behavior:

- repeated SSH connection attempts to port 22

### Assessment

This activity appears suspicious and may indicate automated SSH probing.

All requests were blocked.

---

# 3. Allowed Traffic Analysis

The firewall permitted traffic primarily to public web services.

## Allowed External Traffic

| Source IP | Port | Service |
|---|---|---|
| 203.0.113.77 | 80 | HTTP |
| 198.51.100.150 | 443 | HTTPS |

### Assessment

This traffic appears legitimate because the server hosts public web services.

No obvious anomalies were identified.

---

## Allowed Internal SSH Access

| Source IP | Port | Service |
|---|---|---|
| 192.168.1.50 | 22 | SSH |
| 172.16.1.20 | 22 | SSH |

### Assessment

The activity may represent legitimate administrative access.

However, verification is recommended to confirm:

- authorized administrators
- approved management systems
- absence of compromised internal hosts

---

# Security Impact Assessment

## Positive Security Findings

- Firewall successfully blocked all suspected scanning attempts
- Sensitive administrative services were protected
- Public access was limited primarily to HTTP and HTTPS
- No evidence of successful external access to restricted services

---

## Potential Risks

- Internal scanning activity from `10.10.10.5`
- Continued SSH probing from external sources
- Need to validate internal SSH access activity

---

# Recommended Actions

## Immediate Actions

- Investigate internal host `10.10.10.5`
- Validate SSH access from internal systems
- Review authentication and SSH logs
- Monitor repeated SSH probing activity

---

## Long-Term Recommendations

- Implement IDS/IPS monitoring
- Enable centralized log monitoring
- Configure SSH rate limiting
- Restrict SSH access to approved management hosts
- Continue monitoring for internal reconnaissance activity

---

# Conclusion

The firewall effectively mitigated multiple suspected reconnaissance and connection flooding attempts.

Most malicious or suspicious traffic was blocked before reaching sensitive services.

No clear indicators of compromise were identified from firewall logs alone.

Additional investigation using authentication logs, endpoint telemetry, and intrusion detection systems is recommended to validate internal activity and ensure no compromise occurred.

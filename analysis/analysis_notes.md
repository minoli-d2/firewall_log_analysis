# Firewall Log Analysis

## Scenario

A Linux server protected by UFW (Uncomplicated Firewall) was monitored for suspicious network activity.

The goal of this analysis was to identify potential attacks, suspicious connection attempts, scanning behavior, and allowed traffic patterns from the firewall logs.

The server appears to host public web services while restricting administrative services such as SSH access.

---

# Objectives

- Identify possible port scanning activity
- Detect repeated connection attempts
- Investigate sensitive port targeting
- Analyze allowed vs blocked traffic
- Differentiate internal and external traffic
- Determine whether suspicious behavior exists in allowed traffic

---

# Log Source

```bash
logs/firewall_log.log
```

---

# Tools Used

- Linux command line
- grep
- awk
- sort
- uniq

---

# Step 1 — Identify IPs Targeting Multiple Ports

## Command

```bash
awk ' {

src=""
dpt=""

for(i=1;i<=NF;i++){

if($i ~ /^SRC=/){
split($i,a,"=")
src=a[2]
}

if($i ~ /^DPT=/){
split($i,b,"=")
dpt=b[2]
}

}

if(src!="" && dpt!="")
combo[src,dpt]=1

}

END {

for(x in combo){

split(x,a,SUBSEP)

src=a[1]

count[src]++

}

for(src in count)

print count[src],src

}' logs/firewall_log.log | sort -nr
```

---

# Findings

| Count | Source IP |
|---|---|
| 6 | 198.51.100.7 |
| 4 | 10.10.10.5 |
| 3 | 91.219.236.222 |
| 3 | 185.220.101.1 |

IPs targeting multiple ports may indicate reconnaissance or port scanning activity.

---

# Step 2 — Investigate Possible Port Scanning

## Command

```bash
while read -r ip;do

echo "[Port_Scan] $ip"

grep "$ip" logs/firewall_log.log | awk ' {

timestamp=""
action=""
dpt=""
status=""

timestamp=$1" "$2" "$3

for(i=1;i<=NF;i++){

if($i ~ /^\[UFW/){

gsub(/\]/,"",$(i+1))
action=$(i+1)

}

if($i ~ /^DPT=/){

split($i,a,"=")
dpt=a[2]

status=$(i+1)

}

}

if(action!="" && dpt!="")

print timestamp,action,dpt,status

}'

done < analysis/outputs/portScan_src.txt
```

---

# Port Scan Analysis

## 198.51.100.7

### Targeted Ports

| Port | Service |
|---|---|
| 21 | FTP |
| 22 | SSH |
| 23 | Telnet |
| 25 | SMTP |
| 110 | POP3 |
| 3306 | MySQL |

All requests were blocked by the firewall.

### Assessment

This appears to be suspected external reconnaissance activity targeting sensitive services including SSH, Telnet, and MySQL.

---

## 10.10.10.5

### Targeted Ports

| Port | Service |
|---|---|
| 21 | FTP |
| 22 | SSH |
| 25 | SMTP |
| 445 | SMB |

All requests were blocked.

### Assessment

This is an internal IP address. Internal scanning behavior may indicate:

- a compromised endpoint
- unauthorized scanning
- lateral movement attempts

Further investigation of the endpoint is recommended.

---

## 91.219.236.222

### Targeted Ports

| Port | Service |
|---|---|
| 135 | MS RPC |
| 139 | NetBIOS |
| 445 | SMB |

All requests were blocked.

### Assessment

This activity targeted sensitive Windows networking services commonly abused during lateral movement and exploitation attempts.

---

## 185.220.101.1

### Targeted Ports

| Port | Service |
|---|---|
| 3389 | RDP |
| 5900 | VNC |
| 8080 | Alternate HTTP |

All requests were blocked.

### Assessment

This appears to be suspected remote-access reconnaissance activity targeting remote desktop and management services.

---

# Step 3 — Detect Repeated Connection Attempts

## Command

```bash
awk ' {

src=""
dpt=""

for(i=1;i<=NF;i++){

if($i ~ /^SRC=/){

split($i,a,"=")
src=a[2]

}

if($i ~ /^DPT=/){

split($i,b,"=")
dpt=b[2]

}

}

if(src!="" && dpt!="")

print src,dpt

}' logs/firewall_log.log | sort | uniq -c | sort -nr
```

---

# Findings

| Count | Source IP | Port |
|---|---|---|
| 7 | 45.33.32.1 | 22 |
| 4 | 203.0.113.200 | 22 |
| 3 | 203.0.113.77 | 80 |
| 3 | 198.51.100.150 | 443 |

---

# Repeated Connection Analysis

## 45.33.32.1 → Port 22

Multiple repeated SYN requests to SSH port 22 were detected.

All requests were blocked.

### Assessment

This may indicate:

- SSH connection flooding
- automated probing
- reconnaissance activity

---

## 203.0.113.200 → Port 22

Repeated connection attempts to SSH were detected and blocked.

### Assessment

This activity is suspicious and may represent automated SSH probing.

---

# Step 4 — Analyze Allowed Traffic

## Command

```bash
grep "ALLOW" logs/firewall_log.log | awk ' {

timestamp=""
src=""
dpt=""
status=""

timestamp=$1" "$2" "$3

for(i=1;i<=NF;i++){

if($i ~ /^SRC=/){

split($i,a,"=")
src=a[2]

}

if($i ~ /^DPT=/){

split($i,b,"=")
dpt=b[2]

status=$(i+1)

}

}

if(src!="" && dpt!="")

print timestamp,src,dpt,status

}'
```

---

# Allowed Traffic Findings

| Source IP | Port | Description |
|---|---|---|
| 203.0.113.77 | 80 | Public HTTP access |
| 198.51.100.150 | 443 | Public HTTPS access |
| 192.168.1.50 | 22 | Internal SSH access |
| 172.16.1.20 | 22 | Internal SSH access |

---

# Allowed Traffic Assessment

## Public Web Traffic

External IPs successfully connected to:

- Port 80 HTTP
- Port 443 HTTPS

This behavior is expected because the server hosts public web services.

No obvious anomalies were identified in the allowed web traffic.

---

## Internal SSH Access

Internal IPs:

- 192.168.1.50
- 172.16.1.20

successfully connected to SSH port 22.

### Assessment

This may represent legitimate administrative activity.

However, verification is still recommended to confirm:

- authorized users
- approved administrative hosts
- absence of compromised endpoints

---

# Overall Security Assessment

## Positive Findings

- Firewall successfully blocked all suspected scanning activity
- Sensitive ports were not publicly exposed
- Remote access services remained protected
- Public services were limited primarily to HTTP and HTTPS

---

## Potential Concerns

- Internal scanning activity from `10.10.10.5` requires further investigation
- Repeated SSH connection attempts indicate continued external probing
- Internal SSH access should be validated against authorized administrator systems

---

# Conclusion

The firewall successfully mitigated multiple suspected reconnaissance and connection flooding attempts.

Most suspicious activity originated from external IP addresses and was blocked before reaching sensitive services.

Public web traffic on ports 80 and 443 appeared normal and expected.

No clear signs of successful compromise were identified from the firewall logs alone.

However, internal scanning behavior and internal SSH access should be further investigated using additional log sources such as:

- authentication logs
- SSH logs
- endpoint telemetry
- IDS/IPS alerts

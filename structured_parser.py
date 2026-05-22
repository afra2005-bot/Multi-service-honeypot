import json
import csv

# Central log paths
ssh_log = "../logs/ssh/cowrie.json"
http_log = "../logs/http/http_logs.json"
rdp_log = "../logs/rdp/opencanary.log"

output_file = "structured_dataset.csv"

fieldnames = [
    "timestamp",
    "protocol",
    "src_ip",
    "dst_port",
    "attack_type",
    "username",
    "password",
    "command",
    "url_path",
    "method",
    "alert"
]

rows = []

# ---------------- SSH ----------------
try:
    with open(ssh_log) as f:
        for line in f:
            data = json.loads(line)

            attack_type = data.get("eventid")

            rows.append({
                "timestamp": data.get("timestamp"),
                "protocol": "SSH",
                "src_ip": data.get("src_ip"),
                "dst_port": data.get("dst_port"),
                "attack_type": attack_type,
                "username": data.get("username"),
                "password": data.get("password"),
                "command": data.get("input"),
                "url_path": "",
                "method": "",
                "alert": ""
            })
except:
    pass

# ---------------- HTTP ----------------
try:
    with open(http_log) as f:
        for line in f:
            data = json.loads(line)

            rows.append({
                "timestamp": data.get("timestamp"),
                "protocol": "HTTP",
                "src_ip": data.get("src_ip"),
                "dst_port": 5000,
                "attack_type": "http_request",
                "username": data.get("form_data", {}).get("username"),
                "password": data.get("form_data", {}).get("password"),
                "command": "",
                "url_path": data.get("path"),
                "method": data.get("method"),
                "alert": data.get("alert")
            })
except:
    pass

# ---------------- RDP ----------------
try:
    with open(rdp_log) as f:
        for line in f:
            data = json.loads(line)

            if data.get("dst_port") == 3389:
                rows.append({
                    "timestamp": data.get("utc_time"),
                    "protocol": "RDP",
                    "src_ip": data.get("src_host"),
                    "dst_port": 3389,
                    "attack_type": "rdp_connection",
                    "username": "",
                    "password": "",
                    "command": "",
                    "url_path": "",
                    "method": "",
                    "alert": ""
                })
except:
    pass

# Write structured CSV
with open(output_file, "w", newline="") as csvfile:
    writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(rows)

print("Structured dataset created:", output_file)

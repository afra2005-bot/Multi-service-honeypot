import json
import csv
import os

SSH_LOG = "logs/ssh/cowrie.json"
HTTP_LOG = "logs/http/http_logs.json"
RDP_LOG = "/var/log/opencanary.log"
DATASET = "dataset/structured_dataset.csv"

# Create CSV if not exists
if not os.path.exists(DATASET):
    with open(DATASET, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([
            "timestamp",
            "src_ip",
            "protocol",
            "username",
            "password",
            "command",
            "alert"
        ])

def append_row(row):
    with open(DATASET, "a", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(row)

# ---------------- SSH ----------------
if os.path.exists(SSH_LOG):
    with open(SSH_LOG, "r") as file:
        for line in file:
            try:
                log = json.loads(line)
                if log.get("eventid") == "cowrie.login.failed":
                    append_row([
                        log.get("timestamp"),
                        log.get("src_ip"),
                        "SSH",
                        log.get("username"),
                        log.get("password"),
                        "",
                        "Failed SSH Login"
                    ])
            except:
                continue

# ---------------- HTTP ----------------
if os.path.exists(HTTP_LOG):
    with open(HTTP_LOG, "r") as file:
        for line in file:
            try:
                log = json.loads(line)
                append_row([
                    log.get("timestamp"),
                    log.get("src_ip"),
                    "HTTP",
                    "",
                    "",
                    log.get("path"),
                    ""
                ])
            except:
                continue

# ---------------- RDP ----------------
if os.path.exists(RDP_LOG):
    with open(RDP_LOG, "r") as file:
        for line in file:
            try:
                log = json.loads(line)
                if log.get("logtype") == "rdp.login":
                    append_row([
                        log.get("local_time"),
                        log.get("src_host"),
                        "RDP",
                        "",
                        "",
                        "",
                        "RDP Login Attempt"
                    ])
            except:
                continue

print("All honeypot logs updated successfully.")

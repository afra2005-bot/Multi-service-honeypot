from flask import Flask, render_template, request
import pandas as pd
import json
import os
import csv
import plotly
import plotly.express as px
from apscheduler.schedulers.background import BackgroundScheduler
from datetime import datetime

from ml_engine import predict_attack, train_model

app = Flask(__name__)

BASE_PATH = "/home/sreerag/honeypot_system"

DATASET = f"{BASE_PATH}/dataset/structured_dataset.csv"
POSITION_FILE = f"{BASE_PATH}/dataset/log_pos.json"
METRICS_PATH = f"{BASE_PATH}/model/metrics.json"
ALERT_FILE = f"{BASE_PATH}/alerts.log"

SSH_LOG = f"{BASE_PATH}/logs/ssh/cowrie.json"
HTTP_LOG = f"{BASE_PATH}/logs/http/http_logs.json"
RDP_LOG = "/var/tmp/opencanary.log"


# ==============================
# LOAD POSITIONS
# ==============================
if os.path.exists(POSITION_FILE):
    with open(POSITION_FILE) as f:
        log_positions = json.load(f)
else:
    log_positions = {"ssh": 0, "http": 0, "rdp": 0}


def save_positions():
    with open(POSITION_FILE, "w") as f:
        json.dump(log_positions, f)


# ==============================
# 🔥 ALERT SYSTEM
# ==============================
def generate_alert(ip, protocol, severity):
    alert = f"{datetime.now()} 🚨 {severity} ATTACK from {ip} via {protocol}"
    print(alert)

    with open(ALERT_FILE, "a") as f:
        f.write(alert + "\n")


def load_alerts():
    if os.path.exists(ALERT_FILE):
        with open(ALERT_FILE) as f:
            return f.readlines()[-10:]
    return []


# ==============================
# LOAD ML METRICS
# ==============================
def load_metrics():
    if os.path.exists(METRICS_PATH):
        try:
            with open(METRICS_PATH) as f:
                return json.load(f)
        except:
            pass

    return {
        "accuracy": 0,
        "tpr": 0,
        "fpr": 0,
        "tp": 0,
        "tn": 0,
        "fp": 0,
        "fn": 0
    }


# ==============================
# APPEND (NO DUPLICATE)
# ==============================
def append_row(row):

    if os.path.exists(DATASET):
        with open(DATASET, "r") as f:
            if row[0] in f.read():
                return

    with open(DATASET, "a", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(row)


# ==============================
# DASHBOARD
# ==============================
@app.route("/")
def dashboard():

    if not os.path.exists(DATASET):
        df = pd.DataFrame()
    else:
        try:
            df = pd.read_csv(DATASET)
        except:
            df = pd.DataFrame()

    metrics = load_metrics()
    alerts = load_alerts()

    if df.empty:
        return render_template("dashboard.html",
            total_attacks=0,
            ssh_attacks=0,
            http_attacks=0,
            rdp_attacks=0,
            unique_ips=0,
            full_logs=[],
            protocol_chart=None,
            timeline_chart=None,
            top_ips={},
            model_accuracy=metrics["accuracy"],
            tpr=metrics["tpr"],
            fpr=metrics["fpr"],
            tp=metrics["tp"],
            tn=metrics["tn"],
            fp=metrics["fp"],
            fn=metrics["fn"],
            alerts=alerts
        )

    df["protocol"] = df["protocol"].astype(str).str.upper().str.strip()

    total = len(df)
    ssh = len(df[df["protocol"] == "SSH"])
    http = len(df[df["protocol"] == "HTTP"])
    rdp = len(df[df["protocol"] == "RDP"])
    unique_ips = df["src_ip"].nunique()

    full_logs = df.tail(100).to_dict(orient="records")

    protocol_counts = df["protocol"].value_counts()

    fig = px.pie(
        values=protocol_counts.values,
        names=protocol_counts.index,
        title="Protocol Distribution"
    )

    protocol_chart = json.dumps(fig, cls=plotly.utils.PlotlyJSONEncoder)

    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    timeline = df.groupby(df["timestamp"].dt.floor("min")).size()

    timeline_fig = px.line(
        x=timeline.index,
        y=timeline.values,
        title="Attack Timeline"
    )

    timeline_chart = json.dumps(timeline_fig, cls=plotly.utils.PlotlyJSONEncoder)

    top_ips = df["src_ip"].value_counts().head(5).to_dict()

    return render_template("dashboard.html",
        total_attacks=total,
        ssh_attacks=ssh,
        http_attacks=http,
        rdp_attacks=rdp,
        unique_ips=unique_ips,
        full_logs=full_logs,
        protocol_chart=protocol_chart,
        timeline_chart=timeline_chart,
        top_ips=top_ips,
        model_accuracy=metrics["accuracy"],
        tpr=metrics["tpr"],
        fpr=metrics["fpr"],
        tp=metrics["tp"],
        tn=metrics["tn"],
        fp=metrics["fp"],
        fn=metrics["fn"],
        alerts=alerts
    )


# ==============================
# HTTP HONEYPOT
# ==============================
@app.route('/login', methods=["GET", "POST"])
def login():

    data = {
        "timestamp": str(datetime.now()),
        "protocol": "HTTP",
        "src_ip": request.remote_addr,
        "username": request.values.get("username", ""),
        "password": request.values.get("password", "")
    }

    with open(HTTP_LOG, "a") as f:
        f.write(json.dumps(data) + "\n")

    return "Login Failed", 401


# ==============================
# MONITOR LOGS + ML
# ==============================
def monitor_logs():

    # SSH
    if os.path.exists(SSH_LOG):
        with open(SSH_LOG) as f:
            f.seek(log_positions["ssh"])

            for line in f:
                try:
                    log = json.loads(line)

                    pred = predict_attack(
                        "SSH",
                        log.get("username",""),
                        log.get("password",""),
                        log.get("input","")
                    )

                    if pred == "Attack":
                        generate_alert(log.get("src_ip"), "SSH", "HIGH")

                    append_row([
                        log.get("timestamp"),
                        "SSH",
                        log.get("src_ip"),
                        2222,
                        pred,
                        log.get("username",""),
                        log.get("password",""),
                        log.get("input",""),
                        "",""
                    ])
                except:
                    pass

            log_positions["ssh"] = f.tell()

    # HTTP
    if os.path.exists(HTTP_LOG):
        with open(HTTP_LOG) as f:
            f.seek(log_positions["http"])

            for line in f:
                try:
                    log = json.loads(line)

                    pred = predict_attack(
                        "HTTP",
                        log.get("username",""),
                        log.get("password",""),
                        ""
                    )

                    if pred == "Attack":
                        generate_alert(log.get("src_ip"), "HTTP", "MEDIUM")

                    append_row([
                        log.get("timestamp"),
                        "HTTP",
                        log.get("src_ip"),
                        9000,
                        pred,
                        log.get("username",""),
                        log.get("password",""),
                        "",
                        log.get("url_path",""),
                        log.get("method","")
                    ])
                except:
                    pass

            log_positions["http"] = f.tell()

    # RDP
    if os.path.exists(RDP_LOG):
        with open(RDP_LOG) as f:
            f.seek(log_positions["rdp"])

            for line in f:
                try:
                    log = json.loads(line)

                    pred = predict_attack("RDP","","","")

                    if pred == "Attack":
                        generate_alert(log.get("src_host"), "RDP", "HIGH")

                    append_row([
                        log.get("local_time"),
                        "RDP",
                        log.get("src_host"),
                        3389,
                        pred,
                        "","","","",""
                    ])
                except:
                    pass

            log_positions["rdp"] = f.tell()

    save_positions()
    train_model()


# ==============================
# SCHEDULER
# ==============================
scheduler = BackgroundScheduler()
scheduler.add_job(monitor_logs, "interval", seconds=5)
scheduler.start()


# ==============================
# RUN
# ==============================
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=9000)

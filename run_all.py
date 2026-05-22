import subprocess
import time
import threading
import json
import os
import signal
import sys

print("\n🚀 Starting Honeypot System (Final Clean Version)...\n")


# ==============================
# 🧹 CLEAN OLD PROCESSES
# ==============================
def cleanup():
    print("🧹 Cleaning old processes...")
    os.system("sudo pkill -f opencanaryd")
    os.system("pkill -f cowrie")
    time.sleep(2)


# ==============================
# 🐄 START SSH (COWRIE)
# ==============================
def start_cowrie():
    print("▶ Starting SSH Honeypot (Cowrie)...")

    cmd = """
    cd /home/sreerag/cowrie
    source cowrie-env/bin/activate
    twistd cowrie
    """

    subprocess.Popen(cmd, shell=True, executable="/bin/bash")

    time.sleep(5)

    if os.system("ss -tuln | grep 2222 > /dev/null") == 0:
        print("✅ SSH running on port 2222\n")
    else:
        print("❌ SSH failed to start\n")


# ==============================
# 🐦 START OPENCANARY
# ==============================
def start_opencanary():
    print("▶ Starting OpenCanary (RDP + HTTP)...")

    subprocess.Popen([
        "sudo",
        "/home/sreerag/oc-env/bin/opencanaryd",
        "--start"
    ])

    time.sleep(3)

    if os.system("ss -tuln | grep 3389 > /dev/null") == 0:
        print("✅ RDP running on port 3389")
    else:
        print("❌ RDP failed")

    print("✅ HTTP (OpenCanary) active\n")


# ==============================
# 📡 MONITOR (FIXED VERSION)
# ==============================
def monitor():
    print("📡 Live Monitoring Started...\n")

    cowrie_log = "/home/sreerag/cowrie/var/log/cowrie/cowrie.json"
    canary_log = "/var/tmp/opencanary.log"

    # wait until files exist
    while not os.path.exists(cowrie_log):
        time.sleep(1)

    cowrie = open(cowrie_log)
    canary = open(canary_log)

    # move to end
    cowrie.seek(0, 2)
    canary.seek(0, 2)

    while True:
        try:
            # ================= SSH =================
            while True:
                line = cowrie.readline()
                if not line:
                    break

                try:
                    data = json.loads(line)

                    if data.get("eventid") == "cowrie.login.failed":
                        print("\n🚨 SSH LOGIN ATTEMPT")
                        print("=" * 45)
                        print(f"IP Address : {data.get('src_ip')}")
                        print(f"Username   : {data.get('username')}")
                        print(f"Password   : {data.get('password')}")
                        print(f"Status     : FAILED")
                        print(f"Time       : {data.get('timestamp')}")
                        print("=" * 45)

                    elif data.get("eventid") == "cowrie.login.success":
                        print("\n✅ SSH LOGIN SUCCESS")
                        print("=" * 45)
                        print(f"IP Address : {data.get('src_ip')}")
                        print(f"Username   : {data.get('username')}")
                        print(f"Password   : {data.get('password')}")
                        print(f"Status     : SUCCESS")
                        print(f"Time       : {data.get('timestamp')}")
                        print("=" * 45)

                    elif data.get("eventid") == "cowrie.command.input":
                        print("\n⚡ SSH COMMAND EXECUTED")
                        print("=" * 45)
                        print(f"IP Address : {data.get('src_ip')}")
                        print(f"Command    : {data.get('input')}")
                        print(f"Time       : {data.get('timestamp')}")
                        print("=" * 45)

                except:
                    pass

            # ================= RDP + HTTP =================
            while True:
                line = canary.readline()
                if not line:
                    break

                try:
                    data = json.loads(line)
                    logtype = data.get("logtype")

                    # RDP
                    if logtype == 14001:
                        print("\n🖥️ RDP ATTACK DETECTED")
                        print("=" * 45)
                        print(f"IP Address : {data.get('src_host')}")
                        print(f"Port       : {data.get('dst_port')}")
                        print(f"Time       : {data.get('local_time')}")
                        print("=" * 45)

                    # HTTP
                    elif logtype == 3001:
                        print("\n🌐 HTTP REQUEST DETECTED")
                        print("=" * 45)
                        print(f"IP Address : {data.get('src_host')}")
                        print(f"Port       : {data.get('dst_port')}")
                        print(f"Time       : {data.get('local_time')}")
                        print("=" * 45)

                except:
                    pass

            time.sleep(0.3)

        except:
            pass


# ==============================
# 🚀 START SYSTEM
# ==============================
def start_all():
    cleanup()
    start_cowrie()
    start_opencanary()

    thread = threading.Thread(target=monitor, daemon=True)
    thread.start()


# ==============================
# 🛑 SHUTDOWN
# ==============================
def shutdown(sig, frame):
    print("\n🛑 Stopping honeypots...\n")
    os.system("sudo pkill -f opencanaryd")
    os.system("pkill -f cowrie")
    sys.exit(0)


signal.signal(signal.SIGINT, shutdown)


# ==============================
# ▶ MAIN
# ==============================
if __name__ == "__main__":
    start_all()

    while True:
        time.sleep(10)

import time
import subprocess

INTERVAL = 60  # 1 minutes (60 seconds)

while True:
    print("\n🔄 Rebuilding structured dataset...")
    subprocess.run(["python", "structured_parser.py"])

    print("🤖 Retraining ML model...")
    subprocess.run(["python", "train_model.py"])

    print("✅ Cycle complete. Waiting 1 minutes...\n")
    time.sleep(INTERVAL)

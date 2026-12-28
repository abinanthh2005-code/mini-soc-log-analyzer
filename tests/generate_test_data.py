import pandas as pd
from pathlib import Path
from datetime import datetime, timedelta
BASE_DIR = Path(__file__).resolve().parent.parent
TEST_DIR = BASE_DIR / "tests" / "datasets"
TEST_DIR.mkdir(parents=True, exist_ok=True)
COLUMNS = [
    "Timestamp",
    "EventID",
    "Username",
    "SourceIP",
    "ComputerName",
    "Status"
]
BASE_TIME = datetime(2026, 12, 28, 10, 0, 0)
def generate_logs(count, interval, event_id, ip):
    records = []
    for i in range(count):
        timestamp = BASE_TIME + timedelta(
            seconds=i * interval
        )
        records.append({
            "Timestamp": timestamp.strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
            "EventID": event_id,
            "Username": "testuser",
            "SourceIP": ip,
            "ComputerName": "TEST-SERVER",
            "Status": (
                "Success" if event_id == 4624
                else "Failed"
            )
        })
    return records
def save_dataset(filename, records):
    df = pd.DataFrame(records, columns=COLUMNS)
    df.to_csv(
        TEST_DIR / filename,
        index=False
    )
    print(f"[+] Generated: {filename}")
# TC-02: Successful logins only
save_dataset(
    "tc02_normal.csv",
    generate_logs(10, 15, 4624, "192.168.1.20")
)
# TC-03: Below detection threshold
save_dataset(
    "tc03_below_threshold.csv",
    generate_logs(4, 15, 4625, "203.0.113.10")
)
# TC-04: Medium severity
save_dataset(
    "tc04_medium.csv",
    generate_logs(5, 15, 4625, "203.0.113.20")
)
# TC-05: High severity
save_dataset(
    "tc05_high.csv",
    generate_logs(10, 15, 4625, "203.0.113.30")
)
# TC-06: Critical severity
save_dataset(
    "tc06_critical.csv",
    generate_logs(20, 10, 4625, "203.0.113.40")
)
# TC-07: Failures spread across time
save_dataset(
    "tc07_spread_attempts.csv",
    generate_logs(10, 600, 4625, "203.0.113.60")
)
# TC-08: Different source IP addresses
distributed_logs = []
for i in range(10):
    distributed_logs.extend(
        generate_logs(
            1, 15, 4625, f"198.51.100.{i + 1}"
        )
    )
save_dataset(
    "tc08_distributed.csv",
    distributed_logs
)
print("\n[+] All test datasets generated successfully.")

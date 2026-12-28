import pandas as pd
from pathlib import Path
import argparse
print("=" * 50)
print("              MINI SOC LOG ANALYZER")
print("=" * 50)
# Locate the dataset
BASE_DIR = Path(__file__).resolve().parent.parent
parser = argparse.ArgumentParser(
    description="Mini SOC Log Analyzer"
)
parser.add_argument(
    "--file",
    default=str(BASE_DIR / "data" / "sample_logs.csv"),
    help="Path to the authentication log CSV file"
)
args = parser.parse_args()
LOG_FILE = Path(args.file)
# Load authentication logs
logs = pd.read_csv(LOG_FILE)
print("\n[+] Authentication logs loaded successfully!")
# Display the first five records
print("\n--- Sample Authentication Logs ---")
print(logs.head().to_string(index=False))
# Count authentication events
total_events = len(logs)
# Filter successful login events
successful_logins = logs[logs["EventID"] == 4624]
# Filter failed login events
failed_logins = logs[logs["EventID"] == 4625]
# Display the security summary
print("\n--- Authentication Summary ---")
print(f"Total Events       : {total_events}")
print(f"Successful Logins  : {len(successful_logins)}")
print(f"Failed Logins      : {len(failed_logins)}")
# Group failed login attempts by source IP
failed_attempts = (
    failed_logins.groupby("SourceIP")
    .size()
    .sort_values(ascending=False)
)
print("\n--- Failed Login Attempts by IP ---")
print(failed_attempts.to_string())
print("\n[+] Initial log analysis completed.")
print("=" * 50)
# ==========================================
# BRUTE-FORCE ATTACK DETECTION
# ==========================================
THRESHOLD = 5
TIME_WINDOW = "5min"
# Convert timestamps into datetime format
failed_logins = failed_logins.copy()
failed_logins["Timestamp"] = pd.to_datetime(
    failed_logins["Timestamp"]
)
# Store generated security alerts
alerts = []
print("\n--- Brute-Force Attack Detection ---")
# Analyze failed logins for each source IP
for ip, group in failed_logins.groupby("SourceIP"):
    # Sort events chronologically
    group = group.sort_values("Timestamp")
    # Count failures within a rolling 5-minute window
    attempt_counts = (
        group.set_index("Timestamp")["EventID"]
        .rolling(TIME_WINDOW, closed="both")
        .count()
    )
    max_attempts = int(attempt_counts.max())
    # Check whether the detection threshold is reached
    if max_attempts >= THRESHOLD:
        # Classify alert severity
        if max_attempts >= 20:
            severity = "Critical"
        elif max_attempts >= 10:
            severity = "High"
        else:
            severity = "Medium"
        # Identify the window with the most failures
        window_end = attempt_counts.idxmax()
        window_start = window_end - pd.Timedelta(TIME_WINDOW)
        window_events = group[
            (group["Timestamp"] >= window_start)
            & (group["Timestamp"] <= window_end)
        ]
        # Identify affected user accounts
        usernames = ", ".join(
            sorted(window_events["Username"].unique())
        )
        # Create security alert
        alert = {
            "RuleID": "SOC-001",
            "AlertType": "Potential Brute-Force Attack",
            "SourceIP": ip,
            "TargetUsers": usernames,
            "FailedAttempts": max_attempts,
            "Severity": severity,
            "FirstSeen": window_events["Timestamp"].min(),
            "LastSeen": window_events["Timestamp"].max(),
            "MITRETechnique": "T1110"
        }
        alerts.append(alert)
        # Display security alert
        print("\n[!] SECURITY ALERT")
        print(f"Rule ID         : SOC-001")
        print(f"Source IP       : {ip}")
        print(f"Target Users    : {usernames}")
        print(f"Failed Attempts : {max_attempts}")
        print(f"Severity        : {severity}")
        print(f"MITRE ATT&CK    : T1110 - Brute Force")
        print("-" * 50)
# Display detection summary
print("\n--- Detection Summary ---")
print(f"Total Security Alerts : {len(alerts)}")
if not alerts:
    print("[+] No suspicious brute-force activity detected.")
else:
    print("[!] Suspicious authentication activity detected.")
print("=" * 50)
# ==========================================
# CSV SECURITY ALERT GENERATION
# ==========================================
# Locate the reports directory
REPORT_DIR = BASE_DIR / "reports"
# Create the directory if it does not exist
REPORT_DIR.mkdir(parents=True, exist_ok=True)
# Define the alert report file
ALERT_FILE = REPORT_DIR / "alerts.csv"
# Define CSV columns
alert_columns = [
    "RuleID",
    "AlertType",
    "SourceIP",
    "TargetUsers",
    "FailedAttempts",
    "Severity",
    "FirstSeen",
    "LastSeen",
    "MITRETechnique"
]
# Convert security alerts into a DataFrame
alerts_df = pd.DataFrame(
    alerts,
    columns=alert_columns
)
# Export alerts to a CSV file
alerts_df.to_csv(ALERT_FILE, index=False)
print("\n--- Security Alert Report ---")
print("[+] CSV security alert report generated.")
print(f"Report Location : {ALERT_FILE}")
# ==========================================
# SOC INCIDENT REPORT GENERATION
# ==========================================
from datetime import datetime
INCIDENT_FILE = REPORT_DIR / "incident_report.txt"
with open(INCIDENT_FILE, "w", encoding="utf-8") as report:
    report.write("=" * 60 + "\n")
    report.write("           SOC SECURITY INCIDENT REPORT\n")
    report.write("=" * 60 + "\n")
    report.write(
        f"Report Generated : {datetime.now():%Y-%m-%d %H:%M:%S}\n"
    )
    report.write("Tool             : Mini SOC Log Analyzer\n")
    report.write("Data Source      : Synthetic Authentication Logs\n")
    report.write("Incident Status  : Pending Investigation\n")
    # Authentication summary
    report.write("\n1. AUTHENTICATION SUMMARY\n")
    report.write("-" * 60 + "\n")
    report.write(f"Total Events      : {total_events}\n")
    report.write(f"Successful Logins : {len(successful_logins)}\n")
    report.write(f"Failed Logins     : {len(failed_logins)}\n")
    report.write(f"Security Alerts   : {len(alerts)}\n")
    # Detection methodology
    report.write("\n2. DETECTION METHODOLOGY\n")
    report.write("-" * 60 + "\n")
    report.write("Detection Rule : SOC-001\n")
    report.write("Windows Event  : 4625 - Failed Logon\n")
    report.write("Threshold      : 5 failed attempts\n")
    report.write("Time Window    : 5 minutes\n")
    report.write("MITRE ATT&CK   : T1110 - Brute Force\n")
    report.write("Tactic         : Credential Access\n")
    # Detected security alerts
    report.write("\n3. DETECTED SECURITY ALERTS\n")
    report.write("-" * 60 + "\n")
    for number, alert in enumerate(alerts, start=1):
        report.write(f"\nAlert ID        : ALERT-{number:03d}\n")
        report.write(f"Alert Type      : {alert['AlertType']}\n")
        report.write(f"Source IP       : {alert['SourceIP']}\n")
        report.write(f"Target Users    : {alert['TargetUsers']}\n")
        report.write(f"Failed Attempts : {alert['FailedAttempts']}\n")
        report.write(f"Severity        : {alert['Severity']}\n")
        report.write(f"First Seen      : {alert['FirstSeen']}\n")
        report.write(f"Last Seen       : {alert['LastSeen']}\n")
        report.write(f"MITRE Technique : {alert['MITRETechnique']}\n")
        report.write("-" * 60 + "\n")
    if not alerts:
        report.write("No brute-force alerts generated.\n")
    # Incident assessment
    report.write("\n4. INCIDENT ASSESSMENT\n")
    report.write("-" * 60 + "\n")
    if alerts:
        report.write(
            "Repeated authentication failures indicate "
            "potential brute-force activity.\n"
        )
        report.write(
            "Further investigation is required to confirm "
            "malicious activity or account compromise.\n"
        )
    else:
        report.write(
            "No authentication activity exceeded "
            "the configured detection threshold.\n"
        )
    # Recommended response actions
    report.write("\n5. RECOMMENDED RESPONSE ACTIONS\n")
    report.write("-" * 60 + "\n")
    if alerts:
        recommendations = [
            "Investigate the flagged source IP addresses.",
            "Review authentication logs for affected accounts.",
            "Check for successful logins following failed attempts.",
            "Verify whether the login attempts were authorized.",
            "Consider temporary IP blocking if malicious activity is confirmed.",
            "Enforce multi-factor authentication where applicable.",
            "Escalate confirmed incidents according to SOC procedures.",
            "Continue monitoring for repeated authentication failures."
        ]
    else:
        recommendations = [
            "Continue routine authentication monitoring.",
            "Review detection thresholds periodically."
        ]
    for number, action in enumerate(recommendations, start=1):
        report.write(f"{number}. {action}\n")
    # Project limitations
    report.write("\n6. LIMITATIONS\n")
    report.write("-" * 60 + "\n")
    report.write("This report uses synthetic authentication logs.\n")
    report.write("Detection is rule-based and threshold-dependent.\n")
    report.write("Alerts do not confirm successful account compromise.\n")
    report.write("No automated containment actions are performed.\n")
    report.write("\n" + "=" * 60 + "\n")
    report.write("END OF INCIDENT REPORT\n")
    report.write("=" * 60 + "\n")
print("\n--- SOC Incident Report ---")
print("[+] Incident report generated successfully.")
print(f"Report Location : {INCIDENT_FILE}")
print("\n[+] SOC log analysis completed successfully.")
print("=" * 50)
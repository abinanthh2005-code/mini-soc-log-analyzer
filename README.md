# Mini SOC Log Analyzer

![Python](https://img.shields.io/badge/Python-3.11-blue)
![Pandas](https://img.shields.io/badge/Library-Pandas-purple)
![Domain](https://img.shields.io/badge/Domain-Cybersecurity-red)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-T1110-orange)
![Tests](https://img.shields.io/badge/Tests-8%2F8%20Passed-brightgreen)

## Project Overview

Mini SOC Log Analyzer is a lightweight Python-based cybersecurity tool designed to simulate fundamental Security Operations Center (SOC) activities.
The tool analyzes simulated Windows authentication logs, detects potential brute-force attacks using time-based detection rules, classifies security alerts according to severity, and automatically generates security alert and incident reports.
This project was developed as a hands-on cybersecurity portfolio project to demonstrate practical SOC Analyst skills.

## Objectives

- Analyze Windows authentication events.
- Identify successful and failed login attempts.
- Detect suspicious authentication activity.
- Implement time-based brute-force detection.
- Classify security alerts according to severity.
- Map detected threats to the MITRE ATT&CK framework.
- Automate security alert and incident report generation.
- Validate detection functionality using controlled test scenarios.

## Technologies Used

| Technology | Purpose |
|---|---|
| Python 3.11 | Core application development |
| Pandas | Security log processing and analysis |
| CSV | Authentication datasets and alert reports |
| Visual Studio Code | Development environment |
| Git | Version control |
| GitHub | Project hosting and documentation |
| MITRE ATT&CK | Threat technique classification |

## Project Architecture

```mermaid
flowchart TD
    A[Windows Authentication Logs - Synthetic] --> B[CSV Dataset]
    B --> C[Python Log Analyzer]
    C --> D[Authentication Event Filtering]
    D --> E[Source IP Correlation]
    E --> F[Rolling Five-Minute Detection Window]
    F --> G{Detection Threshold Reached?}
    G -->|No| H[No Alert]
    G -->|Yes| I[Security Alert Generation]
    I --> J[Severity Classification]
    J --> K[MITRE ATT&CK Mapping]
    K --> L[CSV Alert Report]
    K --> M[SOC Incident Report]
```

## Windows Security Event IDs

| Event ID | Description |
|---|---|
| 4624 | Successful account logon |
| 4625 | Failed account logon |
The detection engine primarily analyzes Event ID 4625 to identify repeated authentication failures.

## Detection Methodology

The analyzer performs the following operations:
1. Loads authentication logs from a CSV dataset.
2. Separates successful and failed authentication events.
3. Groups failed login attempts by source IP address.
4. Analyzes events using a rolling five-minute time window.
5. Identifies source IP addresses exceeding the detection threshold.
6. Assigns alert severity based on the maximum number of failed attempts.
7. Maps potential brute-force activity to MITRE ATT&CK T1110.
8. Generates structured security alerts and incident reports.

## Detection Rule

| Parameter | Configuration |
|---|---|
| Rule ID | SOC-001 |
| Rule Name | Potential Brute-Force Attack |
| Event ID | 4625 |
| Detection Threshold | 5 failed login attempts |
| Time Window | 5 minutes |
| Grouping Parameter | Source IP address |
| Detection Type | Rule-based |
| MITRE ATT&CK Technique | T1110 – Brute Force |
| MITRE ATT&CK Tactic | Credential Access |

## Severity Classification

| Failed Attempts Within Five Minutes | Severity |
|---|---|
| 1–4 | Informational — No alert |
| 5–9 | Medium |
| 10–19 | High |
| 20 or more | Critical |
These thresholds are custom configurations developed for this educational prototype.

## MITRE ATT&CK Mapping

- Tactic: Credential Access (TA0006)
- Technique: Brute Force (T1110)
- Detection Indicator: Repeated failed authentication attempts within a short time window.

Reference: https://attack.mitre.org/techniques/T1110/

## Project Structure

```text
mini-soc-log-analyzer/
├── data/
│   └── sample_logs.csv
├── src/
│   └── analyzer.py
├── reports/
│   ├── alerts.csv
│   └── incident_report.txt
├── screenshots/
│   ├── authentication_summary.png
│   ├── detection_results.png
│   ├── alert_report.png
│   ├── incident_report.png
│   └── critical_detection.png
├── tests/
│   ├── datasets/
│   ├── generate_test_data.py
│   └── test_results.md
├── .gitignore
├── requirements.txt
└── README.md
```

## Installation and Usage

### 1. Clone the repository

```bash
git clone https://github.com/abinanthh2005-code/mini-soc-log-analyzer.git
cd mini-soc-log-analyzer
```
### 2. Create a virtual environment
```bash
python -m venv venv
```
### 3. Activate the virtual environment
Windows PowerShell:
```powershell
.\venv\Scripts\Activate.ps1
```
Linux/macOS:
```bash
source venv/bin/activate
```
### 4. Install dependencies
```bash
python -m pip install -r requirements.txt
```
### 5. Execute the analyzer
```bash
python src/analyzer.py
```
### 6. Analyze a custom dataset
```bash
python src/analyzer.py --file path/to/dataset.csv
```
Custom datasets must follow the column structure provided in `data/sample_logs.csv`.
### 7. Generate test datasets
```bash
python tests/generate_test_data.py
```
### 8. Test Critical severity detection
```bash
python src/analyzer.py --file tests/datasets/tc06_critical.csv
```

## Detection Results
The original synthetic dataset contains 25 authentication events.
| Metric | Result |
|---|---:|
| Total authentication events | 25 |
| Successful logins | 8 |
| Failed logins | 17 |
| Suspicious source IP addresses | 2 |
| Security alerts generated | 2 |
| Medium severity alerts | 1 |
| High severity alerts | 1 |

### Detected Security Alerts
| Source IP | Target Account | Failed Attempts | Severity |
|---|---|---:|---|
| 198.51.100.25 | alice | 5 | Medium |
| 203.0.113.50 | admin | 10 | High |

## Screenshots

### Authentication Log Analysis

![Authentication Summary](screenshots/authentication_summary.png)

### Brute-Force Detection Results

![Detection Results](screenshots/detection_results.png)

### Generated CSV Security Alerts

![Alert Report](screenshots/alert_report.png)

### Automated SOC Incident Report

![Incident Report](screenshots/incident_report.png)

### Critical Severity Detection

![Critical Detection](screenshots/critical_detection.png)

## Security Testing and Validation
Eight controlled functional test scenarios were executed to validate the detection engine.
| Test ID | Test Scenario | Result |
|---|---|---|
| TC-01 | Original synthetic dataset | PASS |
| TC-02 | Successful logins only | PASS |
| TC-03 | Below detection threshold | PASS |
| TC-04 | Medium severity detection | PASS |
| TC-05 | High severity detection | PASS |
| TC-06 | Critical severity detection | PASS |
| TC-07 | Time-separated authentication failures | PASS |
| TC-08 | Distributed source IP failures | PASS |

- Total test cases: 8
- Passed: 8
- Failed: 0
- Functional test pass rate: 100%

The results demonstrate correct functionality under controlled synthetic testing conditions and do not establish real-world threat detection accuracy.
Detailed testing documentation: [Test Results](tests/test_results.md)

## Generated Reports

- [CSV Security Alert Report](reports/alerts.csv)
- [SOC Incident Report](reports/incident_report.txt)

Reports are regenerated and overwritten each time the analyzer is executed.

## Recommended Incident Response Actions

- Investigate flagged source IP addresses.
- Review authentication activity for affected accounts.
- Check for successful logins following repeated failures.
- Verify whether authentication attempts were authorized.
- Consider temporary IP blocking when malicious activity is confirmed.
- Enforce multi-factor authentication where applicable.
- Escalate confirmed incidents according to SOC procedures.
- Continue monitoring suspicious authentication activity.

## SOC Analyst Skills Demonstrated

- Security log analysis
- Windows authentication event analysis
- Security event correlation
- Rule-based threat detection
- Brute-force attack identification
- Alert triage and severity classification
- MITRE ATT&CK mapping
- Incident documentation
- Incident response planning
- Python security automation
- Functional security testing
- Git and GitHub version control

## Limitations

- Uses synthetic authentication logs rather than live Windows event logs.
- Detection is dependent on configured thresholds.
- Generates one alert per suspicious source IP based on its peak detection window.
- Distributed and low-frequency attacks may evade detection.
- Does not confirm successful account compromise.
- Does not perform real-time monitoring or automated containment.
- Report generation may fail if an output file is locked by another application.

## Future Enhancements

- Integration with real Windows Event Logs.
- Real-time security log monitoring.
- Password spraying detection.
- Successful login correlation following repeated failures.
- IP reputation enrichment.
- Interactive security monitoring dashboard.
- Integration with SIEM platforms such as Splunk or Wazuh.
- Automated regression testing and improved exception handling.

## Disclaimer

This project is intended for educational purposes and defensive cybersecurity research. All authentication logs are synthetic, and simulated external source IP addresses use documentation-reserved IP ranges.
The tool generates potential security alerts and is not intended to replace enterprise-grade SIEM or intrusion detection systems.

## Author
**Abinanth Harisankaran**
Cybersecurity Portfolio Project 01 — SOC Analysis and Security Automation
GitHub: https://github.com/abinanthh2005-code
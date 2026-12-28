# Security Testing and Validation

## Objective

To validate the functionality of the Mini SOC Log Analyzer against different simulated Windows authentication scenarios.

## Testing Environment

- Operating System: Windows
- Programming Language: Python 3.11
- Data Analysis Library: Pandas
- Development Environment: Visual Studio Code
- Dataset: Synthetic Windows authentication logs
- Detection Method: Rule-based rolling time-window analysis

## Detection Configuration

- Rule ID: SOC-001
- Windows Event ID: 4625
- Detection Threshold: 5 failed login attempts
- Time Window: 5 minutes
- Grouping Parameter: Source IP address
- MITRE ATT&CK Technique: T1110 – Brute Force

## Test Results

| Test ID | Scenario | Expected Result | Actual Result | Status |
|---|---|---|---|---|
| TC-01 | Original synthetic dataset | 2 alerts | 2 alerts | PASS |
| TC-02 | Successful logins only | No alerts | No alerts | PASS |
| TC-03 | Four failed attempts | No alerts | No alerts | PASS |
| TC-04 | Five failed attempts | Medium alert | Medium alert | PASS |
| TC-05 | Ten failed attempts | High alert | High alert | PASS |
| TC-06 | Twenty failed attempts | Critical alert | Critical alert | PASS |
| TC-07 | Time-separated failures | No alerts | No alerts | PASS |
| TC-08 | Distributed source IP failures | No alerts | No alerts | PASS |

## Testing Summary

- Total Test Cases: 8
- Passed: 8
- Failed: 0
- Functional Test Pass Rate: 100%

## Security Observations

The analyzer successfully identified repeated authentication failures within the configured five-minute time window.

Severity classification correctly differentiated Medium, High and Critical alerts.

Isolated authentication failures and failures spread across longer time intervals did not trigger alerts.

Distributed authentication failures demonstrated a limitation of source-IP-based detection.

## Limitations

- Testing was performed using synthetic authentication logs.
- Distributed and low-frequency attacks may evade detection.
- Detection thresholds may require tuning in real-world environments.
- The analyzer generates potential threat alerts rather than confirming account compromise.
- Functional test success does not establish real-world detection accuracy.

## Conclusion

All eight functional test cases passed successfully. The results demonstrate that the Mini SOC Log Analyzer operates according to its defined detection rules under controlled testing conditions.
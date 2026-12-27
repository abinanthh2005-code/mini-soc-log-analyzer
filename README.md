# Mini SOC Log Analyzer

## Project Overview
Mini SOC Log Analyzer is a beginner-level cybersecurity project developed using Python.
It analyzes Windows authentication logs to identify suspicious login activities and detect potential brute-force attacks.

## Objectives
- Analyze Windows authentication logs.
- Identify failed login attempts.
- Detect potential brute-force attacks.
- Classify security alerts based on severity.
- Generate security incident reports.

## Technologies Used
- Python 3
- Pandas
- CSV
- GitHub

## Detection Methodology
The tool analyzes Windows Event ID 4625, which represents a failed login attempt.
It identifies IP addresses with repeated failed login attempts and flags suspicious activity.

## MITRE ATTACK Mapping
- Technique: T1110
- Name: Brute Force

## Project Status
In Development

## Disclaimer
This project uses simulated security logs for academic purposes.

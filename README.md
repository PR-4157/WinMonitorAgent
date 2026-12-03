# Windows service & Process Monitoring Agent

A Python-based Windows Security monitoring tool for process analysis, Windows service auditing, suspicious activity detection, and CSV security reporting.

## Table of Contents
1. Project Overview
2. Problem Statement
3. Project Objectives
4. Key Features
5. System Architecture
6. Technologies Used
7. Project Structure
8. System Requirements
9. Installation
10. Configuration and Baseline
11. Running the Agent
12. Detection Rules
13. Monitoring Reports
14. Testing and Validation
15. Screenshots and Evidence
16. Limitations
17. Future Enhancements
18. Disclaimer
19. Conclusion
20. Author and Repository

## 1. Project Overview 

The Windows Service & Process Monitoring Agent is a lightweight cybersecurity monitoring application developed using Python.

The project monitors running Windows processes, collects Windows service information, and applies predefined detection rules to identify activity that may require further investigation.

Windows Processes and services are essential components of the operating system. However, attackers can also misuse them to execute suspicious programs, maintain persistence, or hide malicious activity.

This project helps identify selected indicators of unusual activity and generates reports that can be reviewed by a user or security analyst. 

## 2. Problem Statement

Monitoring Windows processes and services manually can be difficult because a Windows system may run many applications and background services.

Unexpected process relationships, programs executing from temporary directories, and newly observed services may indicate activity that deserves investigation.

The project addresses this challenge by collecting system information and applying predefined detection rules to highlight selected events. 

## 3. Project Objectives

* Monitor running Windows processes.
* Collect Process IDs (PID) and Parent Process IDs (PPID).
* Identify selected suspicious parent-child process relationships.
* Detect processes executing from temporary and Downloads directories.
* Collect and audit Windows service information.
* Compare observed services with a saved baseline.
* Generate alerts for selected suspicious activity.
* Export monitoring findings into CSV reports.

## 4. Key Features

### Process Monitoring
* Collects process names, PIDs, PPIDs, and executable paths.
* Uses the Python psutil library.
* Handles processes that becomes unavailable or inaccessible during collection.

### Suspicious Process Detection
* Checks selected Office applications launching PowerShell or Command Prompt.
* Flags processes executing from selected temporary or Downloads directories.
* Generates alerts for matching detection conditions.

### Windows Service Auditing
* Collects Windows service information using PowerShell and Windows CIM.
* Records service names, display names, executable paths, startup modes, and states.
* Compares observed services with a previously saved baseline.

### Baseline Comparison
* Stores known service names in a JSON file.
* Identifies services that are not present in the saved baseline.
* Helps investigate unexpected service additions.

### CSV Report Generation
* Records alert timestamps, severity, event type, details, process IDs, and paths.
* Exports results in CSV format.
* Supports review using spreadsheet applications.

## 5. System Architecture

The monitoring agent follows this workflow:
<img width="1090" height="750" alt="image" src="https://github.com/user-attachments/assets/2ba36daf-2d32-4320-89ac-d12237c9e094" />

## 6. Technologies Used

(Technology and Purpose)
- Python 3: - Main programming language
- psutil: - Process information collection
- PowerShell: - Windows service information collection
- Windows CIM: - Service enumeration
- JSON: - Service baseline storage
- CSV: - Security report generation
- Visual Studio Code: - Development environment
- Git and GitHub: - Version control and repository hosting

## 7. Project Structure

The project may contain the following files and folders. Adjust this structure to match the actual contents of your repository.

WinMonitorAgent/
|
|-- venv/
|
|-- monitor.py
|-- test_detection.py
|-- test_parent_child.py
|-- test_temp.py
|
|-- requirements.txt
|-- README.md
|
|-- baseline_services.json
|-- report.csv
|
|-- test_baseline.json
└── test_report.csv

Generated reports and baseline files may appear after the monitoring agent is executed.

## 8. System Requirements

* Windows 10 or Windows 11.
* Python 3.
* PowerShell.
* Internet connection for initial dependency installation.
* Visual Studio Code (recommended).
* Git (for repository management).

## 9. Installation

### Step 1: Clone the repository
''' git clone https://github.com/PR-4157/WinMonitorAgent.git '''

### Step 2: Enter the project directory
''' cd WinMonitorAgent '''

### Step 3: Create a virtual environment
''' python -m venv venv '''

### Step 2: Activate the virtual environment
For Windows PowerShell:
'''.\venv\Scripts\Activate.ps1 '''

If PowerShell blocks activation, run:
''' Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass '''

Then activate the environment again.

### Step 3: Install dependecies
''' python -m pip install -r requirements.txt '''

## 10. Configuration and Baseline

The project uses a services baseline to record previously observed Windows service names.

The baseline is stored in:
''' baseline_services.json '''

The monitoring program uses the baseline to identify services that were not present in the previously saved list.

Review the baseline before replying on it. An existing service is not automatically safe, and a newly observed service is not automatically malicious.

Note: The baseline creation procedure depends on the implementation in monitor.py. Follow the actual program's initialization behaviour.

## 11. Running the Agent

Open PowerShell in the project directory, activate the virtual environment, and execute:

''' python monitor.py '''

The agent is designed to:
1. Collect running process information.
2. Collect Windows service information.
3. Apply configured detection rules.
4. Generate alerts for matching conditions.
5. Produce a CSV monitoring report.

Actual output depends on the Windows environment, permissions, and detection conditions.

## 12. Detection Rules

The project uses predefined heuristic rules.
<img width="589" height="191" alt="Screenshot 2026-12-02 at 8 54 00 PM" src="https://github.com/user-attachments/assets/c3bf197e-b514-4dde-8ff5-f54c9f11dc20" />

Important: These rules identify activity that may require investigation. They do not prove that a process or service is malicious. Legitimate applications and administrative activity can generate false positives.

## 13. Monitoring Reports

The agent can generate a CSV report named:
''' report.csv '''

The report uses fields such as: 

<img width="449" height="178" alt="Screenshot 2026-12-02 at 8 54 10 PM" src="https://github.com/user-attachments/assets/e0cafa26-02e1-4b6d-84d7-c58ce6ff2a9c" />

The report can be opened in Microsoft Excel or another CSV-compatible application.

## 14. Testing and Validation

The project includes or may use separate test scripts for validating detection logic. 

Examples:
### Test new service detection
''' python test_detection.py '''

### Test suspicious parent-child processes.
''' python test_parent_child.py '''

### Test temporary-folder detection
'''python test_temp.py '''

Use these commands only for test scripts that exist in the repository.
Testing should cover:
* Process information collection.
* Windows service collection.
* Service baseline comparison.
* Simulated parent-child process detection.
* Simulated temporary-directory detection.
* CSV report generation.

Clearly distinguish simulated test events form actual system detections.

## 15. Screenshots and Evidence

Add screenshots of your actual project execution to the screenshots/folder.

Recommended evidence:

* Monitoring agent execution in VS Code.

* Process monitoring output.
  <img width="1265" height="819" alt="SMT" src="https://github.com/user-attachments/assets/190d46de-ae90-4a2f-82c4-c4ee7961253b" />

* Windows service collection output.
  <img width="1184" height="774" alt="Windows_service_collection-1" src="https://github.com/user-attachments/assets/17aab4f0-8893-45c6-9baa-36e81f4973fe" />
  <img width="1183" height="777" alt="Windows_service_collection-2" src="https://github.com/user-attachments/assets/a8285182-ff18-4fa4-a783-133cc8dd30bc" />
  <img width="1184" height="776" alt="Windows_service_collection-3" src="https://github.com/user-attachments/assets/c8fa8b69-f3b2-43dc-9b0a-89af2bae7523" />
  <img width="1182" height="776" alt="Windows_service_collection-4" src="https://github.com/user-attachments/assets/6f7418a2-c905-4a65-8284-1a05a6aa6f05" />
  <img width="1184" height="774" alt="Windows_service_collection-5" src="https://github.com/user-attachments/assets/3756153f-098d-4c0f-b05d-252b69bd09d9" />
  <img width="1183" height="775" alt="Windows_service_collection-6" src="https://github.com/user-attachments/assets/b5c14e6c-5fdb-4eff-91f1-625ed211f26b" />
  <img width="1184" height="775" alt="Windows_service_collection-7" src="https://github.com/user-attachments/assets/fdc489d3-7915-4062-84a7-2d3f0e7c63f6" />
  <img width="1182" height="774" alt="Windows_service_collection-8" src="https://github.com/user-attachments/assets/dcbd4723-3926-4b5d-a19a-5f1cff47ab3c" />
  <img width="1184" height="774" alt="Windows_service_collection-9" src="https://github.com/user-attachments/assets/2810a465-77e7-4d35-a4fa-64f24c6a436f" />
  <img width="1184" height="774" alt="Windows_service_collection-10" src="https://github.com/user-attachments/assets/388ce219-5b8c-4291-8eb3-11eba6b3e0ce" />
  <img width="1178" height="774" alt="Windows_service_collection-11" src="https://github.com/user-attachments/assets/9a5d54e8-6711-4ba8-a72e-e8f8c0ed18e0" />

* Generated CSV report.
  <img width="1260" height="822" alt="Report_CSV-1" src="https://github.com/user-attachments/assets/2a2f4cec-c186-4023-8b70-3faba7dafe4c" />
  <img width="1259" height="821" alt="Report_CSV-2" src="https://github.com/user-attachments/assets/41084e63-280b-4ed6-a8af-15b7aa5b51ac" />
  <img width="1260" height="820" alt="Report_CSV-3" src="https://github.com/user-attachments/assets/4306c077-7dce-4b59-89d1-406a2d897460" />
  <img width="1258" height="819" alt="Report_CSV-4" src="https://github.com/user-attachments/assets/57193290-ce0e-4ee1-8b28-7b72099411fd" />
  <img width="1259" height="825" alt="Report_CSV-5" src="https://github.com/user-attachments/assets/40d04750-e831-4201-8b63-8ab0e2bdbf08" />
  <img width="1257" height="820" alt="Report_CSV-6" src="https://github.com/user-attachments/assets/52c5b621-dc76-45c3-a4d6-0a655ec4b3e5" />
  <img width="1259" height="822" alt="Report_CSV-7" src="https://github.com/user-attachments/assets/de27d929-4d3b-494e-854e-a9a8640395d0" />
  <img width="1258" height="820" alt="Report_CSV-8" src="https://github.com/user-attachments/assets/985f8ef7-03fd-4063-8c2c-b7e22d8c714e" />
  <img width="1258" height="820" alt="Report_CSV-9" src="https://github.com/user-attachments/assets/0bb7db5c-d73c-44f0-af7b-861667b2c958" />
  <img width="1260" height="822" alt="Report_CSV-10" src="https://github.com/user-attachments/assets/5552b7a0-e1b9-479b-b608-21ede723f5ca" />
  <img width="1260" height="822" alt="Report_CSV-11" src="https://github.com/user-attachments/assets/44607bb7-0157-4c32-b7b1-655e3c81625b" />
  <img width="1259" height="822" alt="Report_CSV-12" src="https://github.com/user-attachments/assets/0de2f6d5-afe7-4939-bb27-0b02868a06dc" />
  <img width="1259" height="819" alt="Report_CSV-13" src="https://github.com/user-attachments/assets/c1d6a4b5-d117-4d90-a43a-2bdeca6ea7d3" />
  
* Service baseline JSON file.
  <img width="1263" height="822" alt="Services_jason-1" src="https://github.com/user-attachments/assets/c9de3c32-52a4-4633-a8ab-b61ba7d139b5" />
  <img width="1258" height="825" alt="Services_jason-2" src="https://github.com/user-attachments/assets/7ff10a4e-a1e6-43d1-b7de-8d19560bc98b" />
  <img width="1259" height="824" alt="Services_jason-3" src="https://github.com/user-attachments/assets/fd822598-8394-48b3-a928-b86cb480b507" />
  <img width="1260" height="825" alt="Services_jason-4" src="https://github.com/user-attachments/assets/abac61f4-93a8-4279-8a1f-d3cc583f6eea" />
  <img width="1257" height="823" alt="Services_jason-5" src="https://github.com/user-attachments/assets/2f5480a6-41ef-4f27-aa84-f86bc549ed3a" />
  <img width="1258" height="822" alt="Services_jason-6" src="https://github.com/user-attachments/assets/844e90cc-33c1-4394-8d9c-48776a842c5d" />
  <img width="1258" height="822" alt="Services_jason-7" src="https://github.com/user-attachments/assets/93c0b317-bf80-49cc-96fb-131e889e8987" />
  <img width="1260" height="823" alt="Services_jason-8" src="https://github.com/user-attachments/assets/88ee0ddd-4194-4e09-a773-79994c31b138" />
  <img width="1259" height="823" alt="Services_jason-9" src="https://github.com/user-attachments/assets/71af120b-4303-4759-8dae-cc45f1474dcf" />
  <img width="1260" height="821" alt="Services_jason-10" src="https://github.com/user-attachments/assets/753d0162-484a-4679-bd21-a30520469719" />

You can display a screenshot in this README using:
![Monitoring Agent Output]
  <img width="916" height="782" alt="P_M-1" src="https://github.com/user-attachments/assets/ecf37b46-6d99-4a7d-9031-82c1fb27ab3f" />
  <img width="846" height="773" alt="P_M-2" src="https://github.com/user-attachments/assets/4c59c7fe-6e78-413f-9a7d-f71982acc9bc" />
  <img width="841" height="780" alt="P_M-3" src="https://github.com/user-attachments/assets/7c5a7dc6-ec4a-4bc2-a82d-6febe64a228d" />
  <img width="845" height="775" alt="P_M-4" src="https://github.com/user-attachments/assets/e6148edb-5b90-4ce4-8fb7-9c0f3cae71ea" />
  <img width="845" height="776" alt="P_M-5" src="https://github.com/user-attachments/assets/b37eac7d-e65b-47e1-94cd-350db12ed87e" />
  <img width="845" height="776" alt="P_M-6" src="https://github.com/user-attachments/assets/67dfbe24-e155-423a-a758-7bbcd7776e74" />
  <img width="841" height="775" alt="P_M-7" src="https://github.com/user-attachments/assets/61a050b0-bd8f-4fe1-8feb-3af523f70d11" />
  <img width="846" height="776" alt="P_M-8" src="https://github.com/user-attachments/assets/f859fb39-0cce-448f-8059-e3a9347d3d30" />
  <img width="848" height="777" alt="P_M-9" src="https://github.com/user-attachments/assets/e7341a6b-615b-4582-a2df-5864caea9b65" />
  <img width="848" height="778" alt="P_M-10" src="https://github.com/user-attachments/assets/227d5b77-0756-4104-9044-002541166398" />

## 16. Limitations

* The project uses predefined detection rules.
* Legitimate activity may trigger false-positive alerts.
* Newly observed services are not automatically malicious.
* Some process information may require elevated permissions.
* The project does not guarantee detection of all malware.
* The current implementation is an educational monitoring prototype, not a complete antivirus or endpoint detection and response solution.

## 17. Future Enhancements

* Real-time process monitoring.
* Improved detection rules and risk socring.
* Windows startup-entry monitoring.
* Service configuration-change detection.
* File signature verification.
* Historical logging and log rotation.
* Email or desktop notifications.
* Centralized security monitoring dashboard.
* Integration with SIEM platforms.

## 18. Disclaimer

This project is developed for educational and authorized cybersecurity monitoring purposes. 

Use the monitoring agent only on systems that you own or have permission to inspect.

All alters should be reviewed carefully before taking action.

## 19. Conclusion

The Windows service & Process Monitoring Agent demonstrates basic endpoint monitoring and suspicious process and service detection using Python on Windows.

The project collects process and service information, applies security detection rules, and generates CSV reports for further investigation. 

## 20. Author and Repository

Project Name: Windows Service & Process Monitoring Agent

Category: Cybersecurity / Python / Windows Monitoring

Development Environment: Windows 11 ARM Virtual Machine, UTM, Visual Studio Code

GitHub Repository: https://github.com/PR-4157/WinMonitorAgent

### WinMonitorAgent
Windows Service and Process Monitoring Agent using Python for suspicious process and service detection.

Project Status: Educational Cybersecurity Monitoring Prototype

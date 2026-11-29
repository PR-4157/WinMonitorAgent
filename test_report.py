import csv
from datetime import datetime
import os
from monitor import write_report

# Prepare sample security alerts

sample_alerts = [
    {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "severity": "HIGH",
        "type": "Suspicious Parent-Child Relationship",
        "detail": "winword.exe launched powershell.exe",
        "pid": 200,
        "path": r"C:\Windows\System32\WindowsPowershell\v1.0\powershell.exe"
    },
    {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "severity": "MEDIUM",
        "type": "Temporary Folder Execution",
        "detail": "Process running from temporary directory",
        "pid": 300,
        "path": r"C:\Users\Rahul\Appdata\Local\Temp\suspicious_app.exe"
    }
]


# Generate CSV report

def generate_report(alerts, filename="test_report.csv"):

    fieldnames = [
        "timestamp",
        "severity",
        "type",
        "detail",
        "pid",
        "path"
    ]

    with open(filename, "w", newline="", encoding="utf-8") as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()
        writer.writerows(alerts)

    print("\nCSV report generated successfully!")
    print("File:", os.path.abspath(filename))

# Execute the test

if __name__ == "__main__":

    print("\n===== CSV REPORT GENERATION TEST =====")

    print("\nPreparing smaple security alerts...")

    print("Total sample alerts:", len(sample_alerts))

    generate_report(sample_alerts)

    # Verify generated CSV

    print("\nVerifying CSV report...")

    with open("test_report.csv", "r", newline="", encoding="utf-8") as file:

        reader = csv.DictReader(file)

        print("\nCSV column Names:")
        print(reader.fieldnames)

        rows = list(reader)

        print("\nTotal Records:", len(rows))

        for row in rows:
            print("\nAlert Record:")
            print(row)

# Final verification

expected_columns = [
    "timestamp",
    "severity",
    "type",
    "detail",
    "pid",
    "path"
]

if (
    reader.fieldnames == expected_columns
    and len(rows) == len(sample_alerts)
):

    print("\n[PASS] CSV REPORT VALIDATION SUCCESSFUL!")

else:

    print("\n[FAIL] CSV REPORT VALIDATION FAILED!")

print("\n===== TEST COMPLETED ======")

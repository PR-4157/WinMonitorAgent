from monitor import check_unauthorized

# Configure temporary folder markers

TEMP_MARKERS = [
    "\\temp\\",
    "\\appdata\\local\\temp\\"
]


# Simulated process running from Temp
fake_processes = {

    300: {
        "pid": 300,
        "ppid": 100,
        "name": "suspicious_app.exe",
        "exe": r"C:\Users\Rahul\Appdata\Local\Temp\suspicious_app.exe"
    },

    400: {
        "pid": 400,
        "ppid": 1,
        "name": "notepad.exe",
        "exe": r"C:\Windows\System32\notepad.exe"
    },

    500: {
        "pid": 500,
        "ppid": 1,
        "name": "unknown.exe",
        "exe": "C:\\Users\\Rahulkumar\\AppData\\Local\\Temp\\unknown.exe"
    }
}

# Temporary-folder detection fuction

def check_unauthorized(processes):

    alerts = []

    for pid, process in processes.items():

        exe_path = process.get("exe", "")

        normalized_path = exe_path.replace("/", "\\").lower()

        for marker in TEMP_MARKERS:

            if marker in normalized_path:

                alert = {
                    "serverity": "MEDIUM",
                    "type": "Temporary Folder Execution",
                    "name": process.get("name", "Unknown"),
                    "pid": pid,
                    "path": exe_path
                }

                alerts.append(alert)
                break

    return alerts

# Execute test

if __name__ == "__main__":

    print("\n===== TEMPORARY-FOLDER DETECTION TEST =====")

    print("\nSimulated processes:")

    for pid, process in fake_processes.items():

        print(
            "PID:", process["pid"],
            "| Name:", process["name"],
            "| Path:", process["exe"]
        )

    print("\nChecking temporary-folder processes...")

    detected_alerts = check_unauthorized(fake_processes)

    if detected_alerts:

        for alert in detected_alerts:

            print("\n[MEDIUM SEVERITY ALERT]")

            print("Alert Type:", alert["type"])
            print("Process Name:", alert["name"])
            print("Process PID:", alert["pid"])
            print("Executable Path:", alert["path"])

    else:

        print("\nNo temporary-folder processes detected.")

    print("\n====== TEST COMPLETED ======")

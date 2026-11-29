from monitor import check_parent_child

# Configure suspicious process relationships 

SUSPICIOUS_PAIRS = [
    ("winword.exe", "powershell.exe"),
    ("winword.exe", "cmd.exe"),
    ("excel.exe", "powershell.exe"),
    ("excel.exe", "cmd.exe")
]


# Simulated process information
fake_processes = {

    100: {
        "pid": 100,
        "ppid": 1,
        "name": "winword.exe",
        "exe": "c:\\Program Files\\Microsoft Office\\winword.exe"
    },

    200: {
        "pid": 200,
        "ppid": 100,
        "name": "powershell.exe",
        "exe": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    }

}

# Run the detection function

def check_parent_child(processes):

    alerts = []

    for pid, process in processes.items():

        parent_pid = process["ppid"]
        child_name = process["name"].lower()

        parent = processes.get(parent_pid)

        if parent is None:
            continue

        parent_name = parent["name"].lower()

        if (parent_name, child_name) in SUSPICIOUS_PAIRS:

            alert = { 
                "severity": "HIGH",
                "type": "Suspicious Parent-Child Relationship",
                "parent": parent_name,
                "child": child_name,
                "parent_pid": parent_pid,
                "child_pid": pid 
            }

            alerts.append(alert)

    return alerts

# Execute test
if __name__ == "__main__":

    print("\n===== SUSPICIOUS PARENT-CHILD DETECTION TEST =====")

    print("\nSimulated processes:")

    for pid, process in fake_processes.items():
        print(
            "PID:", process["pid"],
            "| PPID:", process["ppid"],
            "| Name:", process["name"]
        )

    print("\nChecking suspicious parent-child relationships...")

    detected_alerts = check_parent_child(fake_processes)

    if detected_alerts:

        for alert in detected_alerts:

            print("\n[HIGH SEVERITY ALERT]")

            print("Alert Type:", alert["type"])
            print("Parent Process:", alert["parent"])
            print("Child Process:", alert["child"])
            print("Parent PID:", alert["parent_pid"])
            print("Child PID:", alert["child_pid"])

    else:

        print("\nNo suspicious process relationship detected.")

    print("\n===== TEST COMPLETED ======")
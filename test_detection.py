import json
import os
from monitor import check_services

# Separate test baseline to protect your actual baseline
BASELINE_FILE = "test_baseline_services.json"

# Step 1: Create original service dataset
baseline_services = [
    {"name": "BITS", "status": "running"},
    {"name": "DHCP", "status": "running"},
    {"name": "WindowsAudio", "status": "running"}
]

# Save the original baseline
def save_baseline(services):

    with open(BASELINE_FILE, "w") as file:
        json.dump(services, file, indent=4)

    print("Test baseline saved successfully!")

# Load the baseline
def load_baseline():

    with open(BASELINE_FILE, "r") as file:
        return json.load(file)

# Detect new services
def detect_new_services(baseline, current_services):

    baseline_names = {
        service["name"].lower()
        for service in baseline
    }

    new_services = []

    for service in current_services:

        if service["name"].lower() not in baseline_names:
            new_services.append(service)

    return new_services

# Run the detection test
if __name__ == "__main__":

    print("\n===== NEW SERVICE DETECTION TEST ======")

    # Initialize baseline if it does not exist
    if not os.path.exists(BASELINE_FILE):
        save_baseline(baseline_services)

    original_baseline = load_baseline()

    print("\nOriginal baseline services:")
    for service in original_baseline:
        print("-", service["name"])

    # Simulate current services
    current_services = original_baseline.copy()

    # Introduce a new simulated service
    current_services.append({
        "name": "TestMaliciousService",
        "status": "running"
    })

    print("\nChecking current services...")

    # Run detection
    detected = detect_new_services(
        original_baseline,
        current_services
    )

    # Display result
    if detected:

        print("\n[ALERT] NEW SERVICE DETECTED!")

        for service in detected:
            print("Service Name:", service.get("name", "Unknown"))
            print("Status:", service.get("status", "Not Available"))

    else:
        print("\nNo new services detected.")

    print("\n===== TEST COMPLETED ======")


# Simulated service imformation
fake_services = [
    {
        "Name": "TestNewService",
        "PathName": "C:\\Windows\\System32\\test.exe"
    },
    {
        "Name": "TestNewService2",
        "PathName": "C:\\Windows\\System32\\test2.exe"
    }
]

# Use a separate testing baseline
alerts = check_services(
    fake_services,
    baseline_file="test_baseline.json"
)

print("\nDetection test results:")

if alerts:
    for alert in alerts:
        print(alert)
else: 
    print("No new services detected.")

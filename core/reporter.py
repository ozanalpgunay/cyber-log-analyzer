import json
import csv
import os

from core.scorer import get_severity
from core.utils import ensure_directory, timestamp_now

def write_json_report(results, output_dir):
    ensure_directory(output_dir)
    path = os.path.join(output_dir, f"report_{timestamp_now()}.json")

    enriched = dict(results)
    enriched["summary"]["severity"] = get_severity(results["summary"]["risk_score"])

    with open(path, "w", encoding="utf-8") as file:
        json.dump(enriched, file, indent=4, ensure_ascii=False)

    return path

def write_txt_report(results, output_dir):
    ensure_directory(output_dir)
    path = os.path.join(output_dir, f"report_{timestamp_now()}.txt")
    severity = get_severity(results["summary"]["risk_score"])

    with open(path, "w", encoding="utf-8") as file:
        file.write("=== CYBER LOG ANALYZER REPORT ===\n\n")
        file.write(f"Total Lines: {results['summary']['total_lines']}\n")
        file.write(f"Failed Logins: {results['summary']['failed_logins']}\n")
        file.write(f"Successful Logins: {results['summary']['success_logins']}\n")
        file.write(f"Invalid Users: {results['summary']['invalid_users']}\n")
        file.write(f"Unique IPs: {results['summary']['unique_ips']}\n")
        file.write(f"Risk Score: {results['summary']['risk_score']}\n")
        file.write(f"Severity: {severity}\n\n")

        file.write("Top IPs:\n")
        for ip, count in results["top_ips"]:
            file.write(f"  - {ip}: {count}\n")

        file.write("\nTop Failed Login IPs:\n")
        for ip, count in results["top_failed_ips"]:
            file.write(f"  - {ip}: {count}\n")

        file.write("\nSuspicious IPs:\n")
        for ip in results["suspicious_ips"]:
            file.write(f"  - {ip}\n")

        file.write("\nTop Endpoints:\n")
        for endpoint, count in results["top_endpoints"]:
            file.write(f"  - {endpoint}: {count}\n")

        file.write("\nEvent Counts:\n")
        for event, count in results["event_counts"].items():
            file.write(f"  - {event}: {count}\n")

    return path

def write_csv_report(results, output_dir):
    ensure_directory(output_dir)
    path = os.path.join(output_dir, f"report_{timestamp_now()}.csv")

    with open(path, "w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(["Metric", "Value"])

        for key, value in results["summary"].items():
            writer.writerow([key, value])

        writer.writerow([])
        writer.writerow(["Suspicious IPs"])
        for ip in results["suspicious_ips"]:
            writer.writerow([ip])

        writer.writerow([])
        writer.writerow(["Top IP", "Count"])
        for ip, count in results["top_ips"]:
            writer.writerow([ip, count])

    return path
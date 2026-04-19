import argparse
from colorama import Fore, init

from config.settings import DEFAULT_REPORT_DIR, DEFAULT_TOP_LIMIT
from core.analyzer import LogAnalyzer
from core.reporter import write_json_report, write_txt_report, write_csv_report
from core.scorer import get_severity
from core.utils import safe_read_lines, get_files_from_path

init(autoreset=True)

def print_banner():
    print(Fore.CYAN + "=" * 60)
    print(Fore.CYAN + "              CYBER LOG ANALYZER")
    print(Fore.CYAN + "=" * 60)

def print_summary(results):
    risk_score = results["summary"]["risk_score"]
    severity = get_severity(risk_score)

    print(Fore.GREEN + "\n[+] Analysis Summary")
    for key, value in results["summary"].items():
        print(f"  {key}: {value}")

    print(f"  severity: {severity}")

    print(Fore.YELLOW + "\n[+] Suspicious IPs")
    if results["suspicious_ips"]:
        for ip in results["suspicious_ips"]:
            print(f"  - {ip}")
    else:
        print("  No suspicious IPs detected.")

    print(Fore.MAGENTA + "\n[+] Top IPs")
    for ip, count in results["top_ips"]:
        print(f"  - {ip}: {count}")

def parse_args():
    parser = argparse.ArgumentParser(description="Cyber Log Analyzer")
    parser.add_argument("--file", help="Path to a single log file")
    parser.add_argument("--dir", help="Path to a directory containing log files")
    parser.add_argument("--bruteforce-threshold", type=int, default=5, help="Threshold for brute force detection")
    parser.add_argument("--top", type=int, default=DEFAULT_TOP_LIMIT, help="Top N items to display")
    parser.add_argument("--report", nargs="*", choices=["json", "txt", "csv"], help="Report formats to generate")
    parser.add_argument("--output", default=DEFAULT_REPORT_DIR, help="Output directory for reports")
    return parser.parse_args()

def main():
    args = parse_args()
    print_banner()

    target = args.file or args.dir
    if not target:
        print(Fore.RED + "[-] Please provide --file or --dir")
        return

    files = get_files_from_path(target)
    if not files:
        print(Fore.RED + "[-] No log files found.")
        return

    analyzer = LogAnalyzer(bruteforce_threshold=args.bruteforce_threshold)

    for file_path in files:
        try:
            lines = safe_read_lines(file_path)
            analyzer.analyze_file_lines(lines, file_path)
            print(Fore.BLUE + f"[+] Processed: {file_path}")
        except Exception as exc:
            print(Fore.RED + f"[-] Failed to read {file_path}: {exc}")

    analyzer.finalize()
    results = analyzer.get_results(top_limit=args.top)

    print_summary(results)

    if args.report:
        generated = []
        if "json" in args.report:
            generated.append(write_json_report(results, args.output))
        if "txt" in args.report:
            generated.append(write_txt_report(results, args.output))
        if "csv" in args.report:
            generated.append(write_csv_report(results, args.output))

        print(Fore.CYAN + "\n[+] Generated Reports")
        for report_file in generated:
            print(f"  - {report_file}")

if __name__ == "__main__":
    main()
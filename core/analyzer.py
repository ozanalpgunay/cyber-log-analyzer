from collections import Counter

from config.settings import (
    DEFAULT_BRUTEFORCE_THRESHOLD,
    FAILED_LOGIN_KEYWORDS,
    SUCCESS_LOGIN_KEYWORDS,
    INVALID_USER_KEYWORDS,
    PRIV_ESC_KEYWORDS,
    SQLI_PATTERNS,
    XSS_PATTERNS,
    PATH_TRAVERSAL_PATTERNS,
    COMMAND_INJECTION_PATTERNS,
    SUSPICIOUS_USER_AGENTS,
    SCORE_MAP,
)
from core.parser import (
    extract_ip,
    extract_status_code,
    extract_http_method,
    extract_url,
    extract_timestamp,
    normalize_line,
)


class LogAnalyzer:
    def __init__(self, bruteforce_threshold=DEFAULT_BRUTEFORCE_THRESHOLD):
        self.bruteforce_threshold = bruteforce_threshold
        self.reset()

    def reset(self):
        self.total_lines = 0
        self.failed_logins = 0
        self.success_logins = 0
        self.invalid_users = 0

        self.ip_counter = Counter()
        self.failed_by_ip = Counter()
        self.status_counter = Counter()
        self.endpoint_counter = Counter()
        self.method_counter = Counter()
        self.event_counter = Counter()

        self.events = []
        self.score = 0
        self.suspicious_ips = set()
        self.file_summaries = []

    def _add_event(self, event_type, line, ip=None, timestamp=None, extra=None):
        self.event_counter[event_type] += 1
        self.score += SCORE_MAP.get(event_type, 0)

        self.events.append({
            "event_type": event_type,
            "ip": ip,
            "timestamp": timestamp,
            "line": line.strip(),
            "extra": extra or {}
        })

    def _contains_any(self, text, keywords):
        return any(keyword in text for keyword in keywords)

    def analyze_line(self, line: str, source_file: str):
        self.total_lines += 1

        normalized = normalize_line(line)
        ip = extract_ip(line)
        timestamp = extract_timestamp(line)
        status = extract_status_code(line)
        method = extract_http_method(line)
        url = extract_url(line)

        if ip:
            self.ip_counter[ip] += 1

        if status:
            self.status_counter[status] += 1

        if method:
            self.method_counter[method] += 1

        if url:
            self.endpoint_counter[url] += 1

        if self._contains_any(normalized, FAILED_LOGIN_KEYWORDS):
            self.failed_logins += 1
            if ip:
                self.failed_by_ip[ip] += 1
            self._add_event("failed_login", line, ip, timestamp, {"source_file": source_file})

        if self._contains_any(normalized, SUCCESS_LOGIN_KEYWORDS):
            self.success_logins += 1
            self._add_event("success_login", line, ip, timestamp, {"source_file": source_file})

        if self._contains_any(normalized, INVALID_USER_KEYWORDS):
            self.invalid_users += 1
            self._add_event("invalid_user", line, ip, timestamp, {"source_file": source_file})

        if self._contains_any(normalized, PRIV_ESC_KEYWORDS):
            self._add_event("privilege_keyword", line, ip, timestamp, {"source_file": source_file})

        if self._contains_any(normalized, SQLI_PATTERNS):
            self._add_event("sqli", line, ip, timestamp, {"source_file": source_file, "url": url})

        if self._contains_any(normalized, XSS_PATTERNS):
            self._add_event("xss", line, ip, timestamp, {"source_file": source_file, "url": url})

        if self._contains_any(normalized, PATH_TRAVERSAL_PATTERNS):
            self._add_event("path_traversal", line, ip, timestamp, {"source_file": source_file, "url": url})

        if self._contains_any(normalized, COMMAND_INJECTION_PATTERNS):
            self._add_event("command_injection", line, ip, timestamp, {"source_file": source_file, "url": url})

        if self._contains_any(normalized, SUSPICIOUS_USER_AGENTS):
            self._add_event("suspicious_user_agent", line, ip, timestamp, {"source_file": source_file})

    def analyze_file_lines(self, lines, source_file: str):
        start_total = self.total_lines
        for line in lines:
            self.analyze_line(line, source_file)

        self.file_summaries.append({
            "file": source_file,
            "lines_processed": self.total_lines - start_total
        })

    def finalize(self):
        for ip, count in self.failed_by_ip.items():
            if count >= self.bruteforce_threshold:
                self.suspicious_ips.add(ip)
                self.event_counter["brute_force"] += 1
                self.score += SCORE_MAP.get("brute_force", 0)

        for status, count in self.status_counter.items():
            if status == 404 and count >= 10:
                self.score += SCORE_MAP.get("http_404_spike", 0)
                self.event_counter["http_404_spike"] += 1
            if status in (401, 403) and count >= 5:
                self.score += SCORE_MAP.get("http_401_403_spike", 0)
                self.event_counter["http_401_403_spike"] += 1

        for ip, count in self.ip_counter.items():
            if count >= 50:
                self.score += SCORE_MAP.get("high_request_volume", 0)
                self.event_counter["high_request_volume"] += 1
                self.suspicious_ips.add(ip)

    def get_results(self, top_limit=10):
        top_ips = self.ip_counter.most_common(top_limit)
        top_failed_ips = self.failed_by_ip.most_common(top_limit)
        top_endpoints = self.endpoint_counter.most_common(top_limit)

        return {
            "summary": {
                "total_lines": self.total_lines,
                "failed_logins": self.failed_logins,
                "success_logins": self.success_logins,
                "invalid_users": self.invalid_users,
                "unique_ips": len(self.ip_counter),
                "risk_score": self.score,
            },
            "top_ips": top_ips,
            "top_failed_ips": top_failed_ips,
            "top_endpoints": top_endpoints,
            "status_codes": dict(self.status_counter),
            "http_methods": dict(self.method_counter),
            "event_counts": dict(self.event_counter),
            "suspicious_ips": sorted(self.suspicious_ips),
            "file_summaries": self.file_summaries,
            "events": self.events,
        }
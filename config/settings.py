DEFAULT_BRUTEFORCE_THRESHOLD = 5
DEFAULT_TOP_LIMIT = 10
DEFAULT_REPORT_DIR = "reports"

FAILED_LOGIN_KEYWORDS = [
    "failed login",
    "authentication failed",
    "invalid password",
    "login failed",
    "failed password",
    "sudo: authentication failure",
    "pam_unix",
]

SUCCESS_LOGIN_KEYWORDS = [
    "login successful",
    "accepted password",
    "authenticated successfully",
    "session opened",
]

INVALID_USER_KEYWORDS = [
    "invalid user",
    "unknown user",
]

PRIV_ESC_KEYWORDS = [
    "sudo",
    "root",
    "privilege escalation",
    "su:",
]

SQLI_PATTERNS = [
    "' or 1=1",
    "\" or 1=1",
    "union select",
    "select * from",
    "drop table",
    "information_schema",
    "sleep(",
]

XSS_PATTERNS = [
    "<script",
    "javascript:",
    "onerror=",
    "onload=",
    "alert(",
]

PATH_TRAVERSAL_PATTERNS = [
    "../",
    "..\\",
    "/etc/passwd",
    "/windows/system32",
]

COMMAND_INJECTION_PATTERNS = [
    ";cat ",
    "; ls",
    "&& whoami",
    "| whoami",
    "; whoami",
    "`whoami`",
]

SUSPICIOUS_USER_AGENTS = [
    "sqlmap",
    "nikto",
    "nmap",
    "masscan",
    "curl",
    "wget",
    "python-requests",
]

SCORE_MAP = {
    "failed_login": 2,
    "success_login": 0,
    "invalid_user": 4,
    "privilege_keyword": 10,
    "brute_force": 15,
    "sqli": 20,
    "xss": 18,
    "path_traversal": 20,
    "command_injection": 20,
    "suspicious_user_agent": 8,
    "http_404_spike": 7,
    "http_401_403_spike": 8,
    "high_request_volume": 10,
}
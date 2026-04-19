from core.patterns import IPV4_REGEX, HTTP_STATUS_REGEX, HTTP_METHOD_REGEX, URL_REGEX, TIMESTAMP_REGEX

def extract_ip(line: str):
    match = IPV4_REGEX.search(line)
    return match.group(0) if match else None

def extract_status_code(line: str):
    match = HTTP_STATUS_REGEX.search(line)
    return int(match.group(1)) if match else None

def extract_http_method(line: str):
    match = HTTP_METHOD_REGEX.search(line)
    return match.group(1) if match else None

def extract_url(line: str):
    match = URL_REGEX.search(line)
    return match.group(1) if match else None

def extract_timestamp(line: str):
    match = TIMESTAMP_REGEX.search(line)
    return match.group(1) if match else None

def normalize_line(line: str) -> str:
    return line.strip().lower()
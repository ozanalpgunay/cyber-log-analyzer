import re

IPV4_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HTTP_STATUS_REGEX = re.compile(r'\s(1\d{2}|2\d{2}|3\d{2}|4\d{2}|5\d{2})\s')
HTTP_METHOD_REGEX = re.compile(r"\b(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b")
URL_REGEX = re.compile(r'"(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+([^"]+)\s+HTTP/\d\.\d"')
TIMESTAMP_REGEX = re.compile(
    r"(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}|"
    r"[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
)
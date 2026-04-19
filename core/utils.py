import os
from datetime import datetime

def ensure_directory(path: str) -> None:
    os.makedirs(path, exist_ok=True)

def timestamp_now() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")

def safe_read_lines(file_path: str):
    with open(file_path, "r", encoding="utf-8", errors="ignore") as file:
        return file.readlines()

def get_files_from_path(path: str):
    if os.path.isfile(path):
        return [path]

    collected = []
    for root, _, files in os.walk(path):
        for name in files:
            if name.lower().endswith((".log", ".txt")):
                collected.append(os.path.join(root, name))
    return collected
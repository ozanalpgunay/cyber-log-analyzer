def get_severity(score: int) -> str:
    if score >= 50:
        return "Critical"
    if score >= 25:
        return "High"
    if score >= 10:
        return "Medium"
    return "Low"
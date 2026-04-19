from core.parser import extract_ip, extract_status_code, extract_http_method, extract_url

def test_extract_ip():
    line = "Failed login attempt from 192.168.1.50"
    assert extract_ip(line) == "192.168.1.50"

def test_extract_status_code():
    line = '192.168.1.20 - - "GET /admin HTTP/1.1" 403 321'
    assert extract_status_code(line) == 403

def test_extract_http_method():
    line = '192.168.1.20 - - "GET /admin HTTP/1.1" 403 321'
    assert extract_http_method(line) == "GET"

def test_extract_url():
    line = '192.168.1.20 - - "GET /admin HTTP/1.1" 403 321'
    assert extract_url(line) == "/admin"
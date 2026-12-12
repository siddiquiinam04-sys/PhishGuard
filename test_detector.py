
from detector import analyze_url

test_urls = [
    "https://google.com",
    "https://github.com",
    "http://secure-login-verify.example.com",
    "http://192.168.1.1/login",
    "https://login-update-password.example.com",
    "https://www.microsoft.com"
]

for url in test_urls:
    result = analyze_url(url)

    print("\nURL:", url)
    print("Score:", result["score"])
    print("Status:", result["status"])
    print("Indicators:", result["indicators"])

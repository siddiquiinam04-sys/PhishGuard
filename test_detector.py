
from detector import analyze_url

test_urls = [
    "https://google.com",
    "https://github.com",
    "http://secure-login-verify.example.com",
    "http://192.168.1.1/login",
    "https://paypal.com",
    "http://verify-account-security.example.com",
    "https://www.microsoft.com",
    "https://login-update-password.example.com"
]

print("\n========== PHISHGUARD TEST RESULTS ==========\n")

for url in test_urls:

    result = analyze_url(url)

    print("URL:", url)
    print("Valid:", result["valid"])
    print("Risk Score:", result["score"])
    print("Status:", result["status"])
    print("Indicators:", result["indicators"])
    print("-" * 60)

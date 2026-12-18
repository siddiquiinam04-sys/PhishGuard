"""Run manually after setting VT_API_KEY in .env."""
from detector import analyze_url
from virustotal import check_url_and_domain

target = "https://www.google.com/"
analysis = analyze_url(target)
if not analysis["valid"]:
    raise SystemExit(analysis["error"])

print(check_url_and_domain(
    analysis["submitted_url"],
    analysis["registered_domain"],
    analysis["is_ip"],
))

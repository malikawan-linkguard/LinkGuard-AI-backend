from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from urllib.parse import urlparse
import socket
import ipaddress
import re

app = FastAPI(title="LinkGuard AI Backend")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["POST"],
    allow_headers=["*"],
)

class LinkRequest(BaseModel):
    url: str
    consent: bool

def analyze_url(url):
    parsed = urlparse(url)
    domain = parsed.hostname or ""

    if not domain or not re.fullmatch(r"[a-zA-Z0-9.-]+", domain):
        raise ValueError("Invalid website domain.")

    try:
        ip = ipaddress.ip_address(domain)
        if not ip.is_global:
            raise ValueError("Private or local IP addresses are not allowed.")
    except ValueError as exc:
        if str(exc) != "Invalid website domain." and "not allowed" in str(exc):
            raise
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", domain):
            raise ValueError("Invalid IP address.")

    if parsed.scheme != "https":
        return domain, 35, ["Website does not use HTTPS."], "Suspicious"

    flags = []
    score = 0

    if "@" in url:
        flags.append("URL contains an unusual @ symbol.")
        score += 25

    if len(url) > 100:
        flags.append("URL is unusually long.")
        score += 10

    if domain.count("-") >= 3:
        flags.append("Domain contains multiple hyphens.")
        score += 15

    if re.search(r"\d{5,}", domain):
        flags.append("Domain contains an unusual number sequence.")
        score += 15

    if not flags:
        flags.append("No basic URL pattern warnings detected.")

    status = "Likely Safe" if score == 0 else (
        "Suspicious" if score < 40 else "Dangerous"
    )

    return domain, score, flags, status

@app.get("/")
def home():
    return {"message": "LinkGuard AI backend is running"}

@app.post("/analyze")
def analyze(request: LinkRequest):
    if not request.consent:
        return {"error": "Consent is required."}

    try:
        parsed = urlparse(request.url.strip())

        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return {"error": "Enter a valid HTTP or HTTPS URL."}

        domain, score, flags, status = analyze_url(request.url.strip())

        return {
            "url": request.url,
            "domain": domain,
            "risk_score": score,
            "domain_age_days": "Not checked yet",
            "google_result": "Not connected yet",
            "virustotal_result": "Not connected yet",
            "flags": flags,
            "status": status,
            "explanation": (
                "This is a basic URL pattern analysis. "
                "External security reputation checks are not connected yet."
            ),
            "recommendation": (
                "Avoid entering passwords or personal information "
                "until the website has been independently verified."
            )
        }

    except ValueError as error:
        return {"error": str(error)}

"""Assurance Verification Script for Scope 4: Production Browser Security (CORS, CSP, HSTS, Proxies)."""

import os
from fastapi.testclient import TestClient

from app.main import (
    app,
    get_cors_origins,
    get_csp_policy,
    get_trusted_proxies,
    is_secure_https_request,
)


def test_browser_security_assurance():
    # 1. CORS Configuration Verification
    # Wildcard rejection in production
    os.environ["DFIS_ENV"] = "production"
    os.environ["DFIS_ALLOWED_ORIGINS"] = "https://forensics.agency.gov, *"
    wildcard_caught = False
    try:
        get_cors_origins()
    except RuntimeError as r_err:
        if "Wildcard" in str(r_err) and "forbidden" in str(r_err).lower():
            wildcard_caught = True
            print(f"[ASSURANCE] CORS Wildcard rejection verified: '{r_err}'")
    assert wildcard_caught, "Wildcard origin '*' MUST be rejected with RuntimeError in production"

    # Fails closed if unset in production
    os.environ.pop("DFIS_ALLOWED_ORIGINS", None)
    closed_origins = get_cors_origins()
    assert closed_origins == [], "Production with unconfigured origins MUST fail closed with empty list"
    print(f"[ASSURANCE] CORS Unconfigured production fail-closed verified: {closed_origins}")

    # Trusted origin handling
    os.environ["DFIS_ALLOWED_ORIGINS"] = "https://forensics.agency.gov"
    trusted_origins = get_cors_origins()
    assert trusted_origins == ["https://forensics.agency.gov"]
    print(f"[ASSURANCE] CORS Configured trusted origins: {trusted_origins}")

    # 2. CSP Policy Verification
    csp = get_csp_policy()
    print(f"[ASSURANCE] Content-Security-Policy: {csp}")
    assert "default-src 'self'" in csp
    assert "script-src 'self'" in csp
    assert "'unsafe-eval'" not in csp, "CSP MUST NOT contain 'unsafe-eval'"
    assert "object-src 'none'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "base-uri 'self'" in csp

    # 3. HSTS Policy & Trusted Reverse Proxy Spoofing Verification
    os.environ["DFIS_ENV"] = "production"
    os.environ["DFIS_TRUSTED_PROXIES"] = "127.0.0.1, 10.0.0.1"

    # Case A: Plain HTTP client in production -> NO HSTS
    http_client = TestClient(app, base_url="http://dfis.local")
    r_http = http_client.get("/api/health")
    assert "strict-transport-security" not in r_http.headers, "HSTS MUST NOT be emitted over plain HTTP"
    print("[ASSURANCE] HSTS Plain HTTP omission verified")

    # Case B: Direct HTTPS client in production -> HSTS Present
    https_client = TestClient(app, base_url="https://dfis.local")
    r_https = https_client.get("/api/health")
    assert "strict-transport-security" in r_https.headers, "HSTS MUST be emitted over direct HTTPS in production"
    assert r_https.headers["strict-transport-security"] == "max-age=31536000; includeSubDomains"
    print(f"[ASSURANCE] HSTS Direct HTTPS header verified: {r_https.headers['strict-transport-security']}")

    # Case C: Untrusted Client Spoofing X-Forwarded-Proto -> NO HSTS
    # When client IP ("testclient") is not in DFIS_TRUSTED_PROXIES
    os.environ["DFIS_TRUSTED_PROXIES"] = "10.0.0.1,10.0.0.2"
    spoof_client = TestClient(app, base_url="http://dfis.local")
    r_spoof = spoof_client.get("/api/health", headers={"X-Forwarded-Proto": "https"})
    assert "strict-transport-security" not in r_spoof.headers, "Untrusted client MUST NOT be able to spoof X-Forwarded-Proto to emit HSTS"
    print("[ASSURANCE] Reverse proxy X-Forwarded-Proto spoofing protection verified")

    # Case C2: Trusted Client with X-Forwarded-Proto -> HSTS Present
    os.environ["DFIS_TRUSTED_PROXIES"] = "10.0.0.1,10.0.0.2,testclient"
    trusted_proxy_client = TestClient(app, base_url="http://dfis.local")
    r_proxy = trusted_proxy_client.get("/api/health", headers={"X-Forwarded-Proto": "https"})
    assert "strict-transport-security" in r_proxy.headers, "Trusted proxy with X-Forwarded-Proto: https MUST emit HSTS"
    print("[ASSURANCE] Trusted reverse proxy X-Forwarded-Proto: https verified")

    # Case D: Development Mode -> NO HSTS even over HTTPS
    os.environ["DFIS_ENV"] = "development"
    r_dev = https_client.get("/api/health")
    assert "strict-transport-security" not in r_dev.headers, "HSTS MUST NOT be emitted in development mode"
    print("[ASSURANCE] HSTS Development mode omission verified")

    print("[ASSURANCE] Scope 4 (Production Browser Security): ALL CHECKS PASSED")


if __name__ == "__main__":
    test_browser_security_assurance()

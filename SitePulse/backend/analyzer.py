"""
SitePulse - Passive Website Intelligence & Security Analyzer
Safe, non-intrusive, SSRF-protected passive inspection engine.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin, urlparse

import certifi
import requests
from bs4 import BeautifulSoup

MAX_REDIRECTS = 5
MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MB cap
REQUEST_TIMEOUT = (6, 12)  # (connect, read) seconds
USER_AGENT = "SitePulse-Passive-Analyzer/1.0 (+passive-public-inspection)"

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
}

SECURITY_HEADERS_INFO: dict[str, dict[str, str]] = {
    "strict-transport-security": {
        "name": "Strict-Transport-Security (HSTS)",
        "meaning": "Instructs browsers to only connect to the site over HTTPS for a specified duration, helping prevent protocol downgrade and cookie hijacking attacks.",
        "recommended": "max-age=31536000; includeSubDomains",
    },
    "content-security-policy": {
        "name": "Content-Security-Policy (CSP)",
        "meaning": "Restricts which scripts, styles, images, and other resources the browser is allowed to load and execute, reducing the impact of Cross-Site Scripting (XSS) and data injection.",
        "recommended": "default-src 'self'; object-src 'none'; base-uri 'self'",
    },
    "x-frame-options": {
        "name": "X-Frame-Options",
        "meaning": "Controls whether the site can be embedded inside <frame>, <iframe>, or <object> elements on other sites, helping protect against clickjacking.",
        "recommended": "DENY or SAMEORIGIN",
    },
    "x-content-type-options": {
        "name": "X-Content-Type-Options",
        "meaning": "Prevents browsers from MIME-sniffing a response away from the declared Content-Type, reducing risks from disguised file uploads or misconfigured content types.",
        "recommended": "nosniff",
    },
    "referrer-policy": {
        "name": "Referrer-Policy",
        "meaning": "Controls how much referrer URL information is shared when users navigate from your site to external destinations, protecting user privacy.",
        "recommended": "strict-origin-when-cross-origin",
    },
    "permissions-policy": {
        "name": "Permissions-Policy",
        "meaning": "Allows a site to declare which browser features and APIs (such as camera, microphone, geolocation) are permitted or disabled.",
        "recommended": "geolocation=(), microphone=(), camera=()",
    },
}


class AnalysisError(Exception):
    """Raised for safe, user-facing validation or network errors."""


NAT64_NETWORK = ipaddress.IPv6Network("64:ff9b::/96")


def _is_ip_public(ip_str: str) -> bool:
    """Return True only if the IP address is globally routable and public."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped:
            ip_obj = ip_obj.ipv4_mapped
        elif ip_obj in NAT64_NETWORK:
            # Unwrap NAT64 (RFC 6052) embedded IPv4 so public NAT64 works while NAT64->private is blocked
            ip_obj = ipaddress.IPv4Address(ip_obj.packed[-4:])

    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    ):
        return False

    return True


def validate_and_resolve_url(raw_url: str) -> tuple[str, str, int, list[str]]:
    """
    Validate URL syntax, scheme, and DNS resolution to prevent SSRF.
    Returns (normalized_url, hostname, port, resolved_public_ips).
    """
    if not raw_url or not isinstance(raw_url, str):
        raise AnalysisError("Please enter a valid website URL.")

    candidate = raw_url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", candidate):
        candidate = f"https://{candidate}"

    parsed = urlparse(candidate)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise AnalysisError("Only HTTP and HTTPS URLs are supported.")

    if parsed.username or parsed.password:
        raise AnalysisError("URLs containing embedded credentials are not allowed.")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise AnalysisError("The URL does not contain a valid hostname.")

    if (
        hostname in BLOCKED_HOSTNAMES
        or hostname.endswith(".local")
        or hostname.endswith(".internal")
        or hostname.endswith(".localhost")
    ):
        raise AnalysisError("Local, internal, or private hostnames cannot be analyzed.")

    try:
        port = parsed.port
    except ValueError:
        raise AnalysisError("The URL contains an invalid port number.")

    if port is None:
        port = 443 if scheme == "https" else 80
    elif port < 1 or port > 65535:
        raise AnalysisError("Port number must be between 1 and 65535.")

    # If hostname is a literal IP, verify it is public before DNS
    try:
        literal_ip = ipaddress.ip_address(hostname)
        if not _is_ip_public(str(literal_ip)):
            raise AnalysisError("Private, loopback, or reserved IP addresses are blocked.")
    except ValueError:
        pass

    try:
        addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise AnalysisError(f"Could not resolve domain name '{hostname}'. Please check the URL.")

    resolved_ips: list[str] = []
    for entry in addr_info:
        ip_str = entry[4][0]
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)
        if not _is_ip_public(ip_str):
            raise AnalysisError(
                "Target resolves to a private, loopback, or restricted network address and was blocked for safety."
            )

    if not resolved_ips:
        raise AnalysisError(f"No public IP addresses found for '{hostname}'.")

    return candidate, hostname, port, resolved_ips


def _safe_fetch(url: str, follow_redirects: bool = True) -> dict[str, Any]:
    """
    Perform an SSRF-safe HTTP(S) GET request with manual redirect revalidation
    and strict response size/timeout caps.
    """
    current_url = url
    redirect_chain: list[dict[str, Any]] = []
    session = requests.Session()
    session.trust_env = False  # Do not inherit system proxy env vars

    total_start = time.perf_counter()
    final_response: requests.Response | None = None
    body_bytes = b""
    truncated = False
    last_host = ""
    last_port = 443
    last_ips: list[str] = []

    try:
        hops = 0
        while True:
            validated_url, hostname, port, ips = validate_and_resolve_url(current_url)
            last_host, last_port, last_ips = hostname, port, ips

            resp = session.get(
                validated_url,
                headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
                timeout=REQUEST_TIMEOUT,
                allow_redirects=False,
                stream=True,
            )

            if follow_redirects and resp.is_redirect and resp.headers.get("Location"):
                location = resp.headers["Location"]
                next_url = urljoin(validated_url, location)
                redirect_chain.append(
                    {
                        "from": validated_url,
                        "status_code": resp.status_code,
                        "to": next_url,
                    }
                )
                resp.close()
                hops += 1
                if hops > MAX_REDIRECTS:
                    raise AnalysisError(f"Exceeded maximum redirect limit ({MAX_REDIRECTS}).")
                current_url = next_url
                continue

            chunks: list[bytes] = []
            read_so_far = 0
            for chunk in resp.iter_content(chunk_size=16384):
                if not chunk:
                    continue
                remaining = MAX_RESPONSE_BYTES - read_so_far
                if len(chunk) > remaining:
                    chunks.append(chunk[:remaining])
                    read_so_far += remaining
                    truncated = True
                    break
                chunks.append(chunk)
                read_so_far += len(chunk)

            body_bytes = b"".join(chunks)
            final_response = resp
            resp.close()
            break
    except AnalysisError:
        raise
    except requests.exceptions.SSLError as exc:
        raise AnalysisError(f"TLS/SSL connection failed: {exc.__class__.__name__}. The site may have an invalid or untrusted certificate.")
    except requests.exceptions.Timeout:
        raise AnalysisError("The target website timed out before responding.")
    except requests.exceptions.ConnectionError:
        raise AnalysisError("Unable to connect to the target website. It may be offline or blocking automated requests.")
    except requests.RequestException:
        raise AnalysisError("An unexpected network error occurred while fetching the website.")
    finally:
        session.close()

    elapsed_ms = round((time.perf_counter() - total_start) * 1000, 1)
    assert final_response is not None

    return {
        "final_url": final_response.url,
        "status_code": final_response.status_code,
        "reason": final_response.reason or "",
        "headers": dict(final_response.headers),
        "raw_headers": final_response.raw.headers if getattr(final_response, "raw", None) else None,
        "elapsed_ms": elapsed_ms,
        "body_bytes": body_bytes,
        "truncated": truncated,
        "redirect_chain": redirect_chain,
        "hostname": last_host,
        "port": last_port,
        "resolved_ips": last_ips,
        "encoding": final_response.encoding or "utf-8",
    }


def _inspect_tls(hostname: str, port: int = 443) -> dict[str, Any]:
    """Passively inspect TLS certificate and protocol details for an HTTPS host."""
    result: dict[str, Any] = {
        "available": False,
        "valid": False,
        "protocol": None,
        "cipher": None,
        "subject": {},
        "issuer": {},
        "valid_from": None,
        "valid_to": None,
        "days_remaining": None,
        "expired": None,
        "san_count": 0,
        "error": None,
    }

    context = ssl.create_default_context(cafile=certifi.where())
    try:
        with socket.create_connection((hostname, port), timeout=6) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                result["available"] = True
                result["valid"] = True
                result["protocol"] = ssock.version()
                cipher_info = ssock.cipher()
                result["cipher"] = cipher_info[0] if cipher_info else None

                if cert:
                    subject_dict = {}
                    for rdn in cert.get("subject", ()):
                        for key, val in rdn:
                            subject_dict[key] = val
                    issuer_dict = {}
                    for rdn in cert.get("issuer", ()):
                        for key, val in rdn:
                            issuer_dict[key] = val

                    result["subject"] = subject_dict
                    result["issuer"] = issuer_dict
                    result["san_count"] = len(cert.get("subjectAltName", ()))

                    not_before = cert.get("notBefore")
                    not_after = cert.get("notAfter")
                    if not_before:
                        result["valid_from"] = not_before
                    if not_after:
                        result["valid_to"] = not_after
                        try:
                            exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                            now_dt = datetime.now(timezone.utc)
                            delta = (exp_dt - now_dt).days
                            result["days_remaining"] = delta
                            result["expired"] = delta < 0
                        except ValueError:
                            pass
    except ssl.SSLCertVerificationError as exc:
        result["available"] = True
        result["valid"] = False
        result["error"] = f"Certificate verification failed: {exc.verify_message}"
    except (socket.timeout, OSError, ssl.SSLError) as exc:
        result["error"] = f"TLS inspection unavailable: {exc.__class__.__name__}"

    return result


def _parse_cookies(headers: dict[str, str], raw_headers: Any) -> list[dict[str, Any]]:
    """Extract Set-Cookie attributes without exposing sensitive cookie values."""
    cookie_strings: list[str] = []
    if raw_headers is not None and hasattr(raw_headers, "getlist"):
        cookie_strings = raw_headers.getlist("Set-Cookie")
    else:
        for k, v in headers.items():
            if k.lower() == "set-cookie":
                cookie_strings.append(v)

    parsed_cookies: list[dict[str, Any]] = []
    for raw in cookie_strings:
        parts = [p.strip() for p in raw.split(";") if p.strip()]
        if not parts:
            continue
        name_val = parts[0]
        cookie_name = name_val.split("=", 1)[0].strip()
        flags_lower = {p.lower(): p for p in parts[1:]}
        samesite_val = None
        for fl_low, fl_orig in flags_lower.items():
            if fl_low.startswith("samesite="):
                samesite_val = fl_orig.split("=", 1)[1].strip()
                break

        parsed_cookies.append(
            {
                "name": cookie_name,
                "secure": "secure" in flags_lower,
                "httponly": "httponly" in flags_lower,
                "samesite": samesite_val or "Not Set",
            }
        )
    return parsed_cookies


def _detect_technologies(headers: dict[str, str], html_text: str, soup: BeautifulSoup) -> list[dict[str, str]]:
    """Detect publicly observable technologies with explicit evidence and confidence."""
    detected: list[dict[str, str]] = []
    seen: set[str] = set()
    headers_lower = {k.lower(): v for k, v in headers.items()}

    def add_tech(name: str, category: str, confidence: str, evidence: str) -> None:
        if name not in seen:
            seen.add(name)
            detected.append(
                {
                    "name": name,
                    "category": category,
                    "confidence": confidence,
                    "evidence": evidence,
                }
            )

    server_hdr = headers_lower.get("server", "")
    if server_hdr:
        s_low = server_hdr.lower()
        if "cloudflare" in s_low or "cf-ray" in headers_lower:
            add_tech("Cloudflare", "CDN / Reverse Proxy", "High", "HTTP Header (Server / CF-Ray)")
        if "nginx" in s_low:
            add_tech(f"Nginx ({server_hdr})", "Web Server", "High", "HTTP Header: Server")
        elif "apache" in s_low:
            add_tech(f"Apache ({server_hdr})", "Web Server", "High", "HTTP Header: Server")
        elif "microsoft-iis" in s_low:
            add_tech(f"Microsoft IIS ({server_hdr})", "Web Server", "High", "HTTP Header: Server")
        elif "gws" in s_low:
            add_tech("Google Web Server (GWS)", "Web Server", "High", "HTTP Header: Server")
        elif "vercel" in s_low or "x-vercel-id" in headers_lower:
            add_tech("Vercel", "Hosting / Edge Platform", "High", "HTTP Header (Server / X-Vercel-Id)")
        elif "netlify" in s_low or "x-nf-request-id" in headers_lower:
            add_tech("Netlify", "Hosting / Edge Platform", "High", "HTTP Header")
        elif "cloudflare" not in s_low:
            add_tech(server_hdr, "Web Server / Proxy", "Medium", "HTTP Header: Server")

    powered_by = headers_lower.get("x-powered-by", "")
    if powered_by:
        add_tech(powered_by, "Backend Runtime / Framework", "High", "HTTP Header: X-Powered-By")

    meta_gen = soup.find("meta", attrs={"name": re.compile(r"^generator$", re.I)})
    if meta_gen and meta_gen.get("content"):
        gen_val = str(meta_gen.get("content")).strip()
        add_tech(gen_val, "CMS / Site Generator", "High", 'HTML <meta name="generator">')

    html_lower = html_text.lower()
    if "/wp-content/" in html_lower or "/wp-includes/" in html_lower:
        add_tech("WordPress", "CMS", "High", "Public /wp-content/ or /wp-includes/ paths")
    if "cdn.shopify.com" in html_lower or "shopify.theme" in html_lower:
        add_tech("Shopify", "E-Commerce Platform", "High", "Public Shopify CDN / theme signature")
    if "__next_data__" in html_lower or "/_next/static/" in html_lower:
        add_tech("Next.js", "Frontend Framework", "High", "Public __NEXT_DATA__ or /_next/static/ assets")
    elif "data-reactroot" in html_lower or "react-dom" in html_lower:
        add_tech("React", "Frontend Library", "Medium", "DOM attribute / script reference")
    if "ng-version=" in html_lower:
        add_tech("Angular", "Frontend Framework", "High", "DOM ng-version attribute")
    if "__nuxt" in html_lower or "/_nuxt/" in html_lower:
        add_tech("Nuxt.js", "Frontend Framework", "High", "Public /_nuxt/ or __NUXT__ signature")
    if "bootstrap" in html_lower and ("bootstrap.min.css" in html_lower or "bootstrap.css" in html_lower or "bootstrap.bundle" in html_lower):
        add_tech("Bootstrap", "CSS Framework", "Medium", "Public Bootstrap asset reference")
    if "jquery" in html_lower and ("jquery.min.js" in html_lower or "jquery-" in html_lower):
        add_tech("jQuery", "JavaScript Library", "Medium", "Public jQuery script reference")

    return detected


def _check_security_txt(base_url: str) -> dict[str, Any]:
    """Passively check for /.well-known/security.txt using the SSRF-safe fetcher."""
    parsed = urlparse(base_url)
    target = f"{parsed.scheme}://{parsed.netloc}/.well-known/security.txt"
    try:
        res = _safe_fetch(target, follow_redirects=False)
        content_type = res["headers"].get("Content-Type", "").lower()
        body_text = res["body_bytes"].decode("utf-8", errors="replace").strip()
        is_valid_txt = res["status_code"] == 200 and ("text/plain" in content_type or "contact:" in body_text.lower())
        return {
            "available": is_valid_txt,
            "url": target,
            "status_code": res["status_code"],
        }
    except AnalysisError:
        return {"available": False, "url": target, "status_code": None}


def analyze_website(raw_url: str) -> dict[str, Any]:
    """Run full passive, non-intrusive analysis on a publicly accessible website."""
    fetch = _safe_fetch(raw_url, follow_redirects=True)
    final_url: str = fetch["final_url"]
    parsed_final = urlparse(final_url)
    is_https = parsed_final.scheme.lower() == "https"
    headers: dict[str, str] = fetch["headers"]
    headers_lower = {k.lower(): v for k, v in headers.items()}

    # Decode HTML safely
    raw_bytes: bytes = fetch["body_bytes"]
    content_type = headers_lower.get("content-type", "")
    is_html = "text/html" in content_type.lower() or "application/xhtml+xml" in content_type.lower() or not content_type
    html_text = raw_bytes.decode(fetch["encoding"], errors="replace") if is_html else ""
    soup = BeautifulSoup(html_text, "html.parser") if html_text else BeautifulSoup("", "html.parser")

    # A. Website Overview
    title_tag = soup.find("title")
    title = title_tag.get_text(strip=True) if title_tag else ""
    desc_tag = soup.find("meta", attrs={"name": re.compile(r"^description$", re.I)})
    description = str(desc_tag.get("content")).strip() if desc_tag and desc_tag.get("content") else ""
    viewport_tag = soup.find("meta", attrs={"name": re.compile(r"^viewport$", re.I)})
    has_viewport = bool(viewport_tag and viewport_tag.get("content"))
    html_tag = soup.find("html")
    lang_attr = str(html_tag.get("lang")).strip() if html_tag and html_tag.get("lang") else ""
    canonical_tag = soup.find("link", attrs={"rel": re.compile(r"^canonical$", re.I)})
    canonical_url = str(canonical_tag.get("href")).strip() if canonical_tag and canonical_tag.get("href") else ""

    overview = {
        "requested_url": raw_url.strip(),
        "final_url": final_url,
        "hostname": fetch["hostname"],
        "title": title or "Not specified",
        "has_title": bool(title),
        "description": description or "Not specified",
        "has_description": bool(description),
        "status_code": fetch["status_code"],
        "status_text": fetch["reason"],
        "response_time_ms": fetch["elapsed_ms"],
        "accessible": 200 <= fetch["status_code"] < 400,
        "redirect_count": len(fetch["redirect_chain"]),
        "redirect_chain": fetch["redirect_chain"],
        "language": lang_attr or "Not specified",
        "canonical_url": canonical_url or "Not specified",
        "has_viewport": has_viewport,
    }

    # D. Security Analysis: TLS + Headers + Cookies
    tls_info = _inspect_tls(fetch["hostname"], fetch["port"] if is_https else 443) if is_https else {
        "available": False,
        "valid": False,
        "error": "Website was loaded over unencrypted HTTP.",
    }

    security_headers: list[dict[str, Any]] = []
    present_headers_count = 0
    for hdr_key, meta in SECURITY_HEADERS_INFO.items():
        val = headers_lower.get(hdr_key)
        configured = bool(val)
        if configured:
            present_headers_count += 1
        security_headers.append(
            {
                "header": meta["name"],
                "key": hdr_key,
                "configured": configured,
                "value": val if val else "Missing",
                "meaning": meta["meaning"],
                "recommended": meta["recommended"],
            }
        )

    cookies = _parse_cookies(headers, fetch["raw_headers"])

    # Mixed content passive check (HTTP resources on HTTPS page)
    mixed_content_urls: list[str] = []
    if is_https and html_text:
        for tag in soup.find_all(["script", "img", "link", "iframe"]):
            attr = "href" if tag.name == "link" else "src"
            val = tag.get(attr)
            if isinstance(val, str) and val.strip().lower().startswith("http://"):
                mixed_content_urls.append(val.strip())

    # H. Privacy Analysis
    privacy_links: list[str] = []
    terms_links: list[str] = []
    contact_emails: list[str] = []
    contact_links: list[str] = []
    for a_tag in soup.find_all("a", href=True):
        href = str(a_tag["href"]).strip()
        text = a_tag.get_text(" ", strip=True).lower()
        href_low = href.lower()
        if "privacy" in text or "privacy" in href_low:
            privacy_links.append(urljoin(final_url, href))
        if "terms" in text or "terms-of-service" in href_low or "tos" in href_low:
            terms_links.append(urljoin(final_url, href))
        if href_low.startswith("mailto:"):
            email = href[7:].split("?")[0].strip()
            if email and email not in contact_emails:
                contact_emails.append(email)
        elif "contact" in text or "contact" in href_low:
            contact_links.append(urljoin(final_url, href))

    security_txt = _check_security_txt(final_url)

    privacy = {
        "has_privacy_policy": len(privacy_links) > 0,
        "privacy_policy_urls": list(dict.fromkeys(privacy_links))[:3],
        "has_terms": len(terms_links) > 0,
        "cookies_observed": len(cookies),
        "cookies": cookies,
        "public_contact_emails": contact_emails[:5],
        "has_contact_page": len(contact_links) > 0 or len(contact_emails) > 0,
        "security_txt": security_txt,
    }

    # F. Performance Analysis
    content_length_hdr = headers_lower.get("content-length")
    page_size_bytes = int(content_length_hdr) if content_length_hdr and content_length_hdr.isdigit() else len(raw_bytes)
    content_encoding = headers_lower.get("content-encoding", "None detected")
    cache_control = headers_lower.get("cache-control", "Not specified")
    script_count = len(soup.find_all("script", src=True))
    stylesheet_count = len(soup.find_all("link", rel=re.compile(r"stylesheet", re.I)))
    img_tags = soup.find_all("img")
    img_count = len(img_tags)
    imgs_missing_alt = sum(1 for img in img_tags if not img.get("alt"))

    perf_suggestions: list[str] = []
    if fetch["elapsed_ms"] > 1200:
        perf_suggestions.append("Server response time exceeded 1.2s; consider server-side caching, CDN edge caching, or backend query optimization.")
    if content_encoding == "None detected" and page_size_bytes > 1024:
        perf_suggestions.append("No Content-Encoding (gzip or brotli) header was detected; enabling compression can significantly reduce transfer size.")
    if cache_control == "Not specified":
        perf_suggestions.append("No Cache-Control header was observed; configuring caching policies helps repeat visitors load pages faster.")
    if script_count > 15:
        perf_suggestions.append(f"Detected {script_count} external script tags; bundling, deferring, or trimming unused scripts can improve load speed.")
    if not perf_suggestions:
        perf_suggestions.append("Basic response time and compression/caching headers look reasonable based on this passive fetch.")

    performance = {
        "response_time_ms": fetch["elapsed_ms"],
        "status_code": fetch["status_code"],
        "page_size_bytes": page_size_bytes,
        "page_size_kb": round(page_size_bytes / 1024, 2),
        "truncated_at_limit": fetch["truncated"],
        "content_encoding": content_encoding,
        "cache_control": cache_control,
        "external_scripts": script_count,
        "stylesheets": stylesheet_count,
        "images": img_count,
        "suggestions": perf_suggestions,
        "scope_note": "Measurements reflect a single passive HTTP fetch (not a full browser Lighthouse or Core Web Vitals audit).",
    }

    # G. Technology Detection
    technologies = _detect_technologies(headers, html_text, soup)

    # E. Potential Vulnerabilities / Configuration Weaknesses (Passive)
    findings: list[dict[str, str]] = []

    if not is_https:
        findings.append(
            {
                "name": "Unencrypted HTTP Transport",
                "category": "Configuration Weakness",
                "severity": "High",
                "description": "The final destination URL uses unencrypted HTTP instead of HTTPS.",
                "why_it_matters": "Data transmitted over HTTP can be intercepted or modified in transit on untrusted networks.",
                "possible_impact": "Exposure of user traffic, session tokens, or form submissions to eavesdropping or tampering.",
                "remediation": "Install a valid TLS certificate and redirect all HTTP traffic to HTTPS.",
            }
        )
    elif tls_info.get("expired"):
        findings.append(
            {
                "name": "Expired TLS Certificate",
                "category": "Configuration Weakness",
                "severity": "High",
                "description": "The site's TLS certificate appears to be past its expiration date.",
                "why_it_matters": "Browsers will display security warnings and block users from trusting the connection.",
                "possible_impact": "Loss of user trust and potential man-in-the-middle risk if users bypass warnings.",
                "remediation": "Renew and deploy a valid TLS certificate immediately (e.g., via automated ACME/Let's Encrypt).",
            }
        )
    elif not tls_info.get("valid"):
        findings.append(
            {
                "name": "TLS Certificate Validation Issue",
                "category": "Configuration Weakness",
                "severity": "Medium",
                "description": tls_info.get("error") or "TLS certificate could not be verified.",
                "why_it_matters": "Untrusted or misconfigured certificates cause browser warnings and weaken transport trust.",
                "possible_impact": "Visitors may be blocked or exposed to connection interception.",
                "remediation": "Ensure the full certificate chain is properly installed and matches the domain name.",
            }
        )

    if is_https and not headers_lower.get("strict-transport-security"):
        findings.append(
            {
                "name": "Missing Strict-Transport-Security (HSTS) Header",
                "category": "Configuration Weakness",
                "severity": "Low",
                "description": "The server did not send a Strict-Transport-Security header.",
                "why_it_matters": "Without HSTS, initial requests to http:// may be vulnerable to downgrade attacks before redirecting to HTTPS.",
                "possible_impact": "Increased risk of SSL stripping on public or untrusted networks.",
                "remediation": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' over HTTPS.",
            }
        )

    if not headers_lower.get("content-security-policy"):
        findings.append(
            {
                "name": "Missing Content-Security-Policy (CSP) Header",
                "category": "Potential Risk",
                "severity": "Medium",
                "description": "No Content-Security-Policy header was observed in the HTTP response.",
                "why_it_matters": "Note: A missing CSP does not mean the site has an XSS vulnerability, but CSP provides defense-in-depth if an injection bug exists.",
                "possible_impact": "Greater potential impact if a Cross-Site Scripting (XSS) flaw exists in application code.",
                "remediation": "Define a Content-Security-Policy starting in Report-Only mode, then enforce strict script/object sources.",
            }
        )

    if not headers_lower.get("x-frame-options") and "frame-ancestors" not in headers_lower.get("content-security-policy", "").lower():
        findings.append(
            {
                "name": "Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)",
                "category": "Configuration Weakness",
                "severity": "Low",
                "description": "Neither X-Frame-Options nor CSP frame-ancestors was detected.",
                "why_it_matters": "Other websites may be able to embed this page inside a hidden or overlaid iframe.",
                "possible_impact": "Potential clickjacking risk for authenticated user actions if the site supports sensitive interactions.",
                "remediation": "Set 'X-Frame-Options: SAMEORIGIN' (or 'DENY') and/or CSP 'frame-ancestors'.",
            }
        )

    if not headers_lower.get("x-content-type-options"):
        findings.append(
            {
                "name": "Missing X-Content-Type-Options Header",
                "category": "Configuration Weakness",
                "severity": "Low",
                "description": "The 'X-Content-Type-Options: nosniff' header was not observed.",
                "why_it_matters": "Some browsers may attempt to guess (MIME-sniff) content types rather than strictly following Content-Type.",
                "possible_impact": "Minor risk of content-type confusion if user-supplied files are served.",
                "remediation": "Add 'X-Content-Type-Options: nosniff' to all responses.",
            }
        )

    if not headers_lower.get("referrer-policy"):
        findings.append(
            {
                "name": "Missing Referrer-Policy Header",
                "category": "Informational",
                "severity": "Informational",
                "description": "No Referrer-Policy header was detected.",
                "why_it_matters": "Browsers fall back to default referrer behavior, which may share URL paths with third-party sites.",
                "possible_impact": "Minor privacy leakage of internal URL paths or query parameters to external links.",
                "remediation": "Set 'Referrer-Policy: strict-origin-when-cross-origin'.",
            }
        )

    if mixed_content_urls:
        findings.append(
            {
                "name": "Potential Mixed Content References",
                "category": "Potential Risk",
                "severity": "Medium",
                "description": f"Found {len(mixed_content_urls)} HTTP resource reference(s) inside an HTTPS page.",
                "why_it_matters": "Loading scripts or assets over HTTP on an HTTPS page weakens transport security.",
                "possible_impact": "Browsers may block active mixed content or display 'Not Secure' warnings.",
                "remediation": "Update all embedded script, stylesheet, and image URLs to use HTTPS.",
            }
        )

    weak_cookies = [c for c in cookies if (is_https and not c["secure"]) or not c["httponly"]]
    if weak_cookies:
        findings.append(
            {
                "name": "Cookies Missing Recommended Security Flags",
                "category": "Configuration Weakness",
                "severity": "Low",
                "description": f"{len(weak_cookies)} observed Set-Cookie header(s) lack Secure and/or HttpOnly flags.",
                "why_it_matters": "HttpOnly prevents client-side scripts from reading cookies, while Secure ensures cookies are only sent over HTTPS.",
                "possible_impact": "Increased exposure of cookie values if an XSS flaw exists or if traffic is downgraded to HTTP.",
                "remediation": "Mark session and sensitive cookies with Secure, HttpOnly, and SameSite=Lax or Strict.",
            }
        )

    if headers_lower.get("x-powered-by") or (headers_lower.get("server") and re.search(r"\d+\.\d+", headers_lower["server"])):
        findings.append(
            {
                "name": "Server / Technology Version Disclosure",
                "category": "Informational",
                "severity": "Informational",
                "description": "HTTP headers expose server or runtime version information.",
                "why_it_matters": "Version banners help automated scanners fingerprint software versions.",
                "possible_impact": "Slightly easier reconnaissance for attackers; not a vulnerability by itself.",
                "remediation": "Remove X-Powered-By and configure your web server to omit detailed version numbers.",
            }
        )

    # B. Advantages & C. Disadvantages (strictly evidence-based)
    advantages: list[str] = []
    disadvantages: list[str] = []

    if is_https:
        advantages.append("HTTPS is enabled, encrypting traffic in transit.")
    else:
        disadvantages.append("Website is served over unencrypted HTTP.")

    if is_https and tls_info.get("valid") and not tls_info.get("expired"):
        advantages.append(f"Valid TLS certificate observed ({tls_info.get('protocol') or 'TLS'}).")
    elif is_https:
        disadvantages.append("TLS certificate validation issue or expiration detected.")

    if present_headers_count >= 4:
        advantages.append(f"Strong security header coverage ({present_headers_count}/6 key headers configured).")
    elif present_headers_count > 0:
        advantages.append(f"Partial security headers configured ({present_headers_count}/6 key headers present).")
        disadvantages.append(f"Missing {6 - present_headers_count} of 6 recommended HTTP security headers.")
    else:
        disadvantages.append("None of the 6 common HTTP security headers were detected.")

    if has_viewport:
        advantages.append("Mobile viewport meta tag is present (responsive design indicator).")
    else:
        disadvantages.append("Missing <meta name='viewport'> tag, which may affect mobile responsiveness.")

    if title and description:
        advantages.append("Page includes both <title> and meta description for clarity and SEO.")
    else:
        if not title:
            disadvantages.append("Missing HTML <title> tag.")
        if not description:
            disadvantages.append("Missing HTML meta description.")

    if privacy["has_privacy_policy"]:
        advantages.append("Public privacy policy link detected.")
    else:
        disadvantages.append("No obvious privacy policy link was detected on the landing page.")

    if lang_attr:
        advantages.append(f"HTML language attribute is declared (lang='{lang_attr}').")
    else:
        disadvantages.append("HTML <html> tag is missing a 'lang' accessibility attribute.")

    if img_count > 0 and imgs_missing_alt > 0:
        disadvantages.append(f"{imgs_missing_alt} of {img_count} image(s) are missing alt attributes.")
    elif img_count > 0:
        advantages.append("All inspected images include alt attributes for accessibility.")

    if fetch["elapsed_ms"] <= 800:
        advantages.append(f"Fast initial server response ({fetch['elapsed_ms']} ms).")
    elif fetch["elapsed_ms"] > 1500:
        disadvantages.append(f"Slow initial server response ({fetch['elapsed_ms']} ms).")

    if security_txt["available"]:
        advantages.append("Publishes /.well-known/security.txt for vulnerability disclosure.")

    # Security Configuration Score (transparently derived from observed checks)
    score = 0
    if is_https:
        score += 25
    if is_https and tls_info.get("valid") and not tls_info.get("expired"):
        score += 20
    # Up to 42 points for 6 security headers (7 pts each)
    score += present_headers_count * 7
    # Up to 8 points for cookie hygiene (or full 8 if no cookies set)
    if not cookies:
        score += 8
    elif not weak_cookies:
        score += 8
    else:
        score += 3
    # 5 points for no mixed content
    if not mixed_content_urls:
        score += 5

    score = max(0, min(100, score))

    if score >= 80:
        assessment = "Strong"
    elif score >= 60:
        assessment = "Moderate"
    elif score >= 40:
        assessment = "Needs Improvement"
    else:
        assessment = "High Risk"

    # I. Recommendations Checklist
    recommendations: list[dict[str, str]] = []
    for f in findings:
        recommendations.append(
            {
                "priority": f["severity"],
                "title": f["name"],
                "action": f["remediation"],
            }
        )
    if not privacy["has_privacy_policy"]:
        recommendations.append(
            {
                "priority": "Low",
                "title": "Publish a Clear Privacy Policy",
                "action": "Add an accessible Privacy Policy link in the site footer explaining data collection and cookies.",
            }
        )
    if not security_txt["available"]:
        recommendations.append(
            {
                "priority": "Informational",
                "title": "Add /.well-known/security.txt",
                "action": "Publish a security.txt file (RFC 9116) so security researchers know how to responsibly contact your team.",
            }
        )
    if not has_viewport:
        recommendations.append(
            {
                "priority": "Low",
                "title": "Add Responsive Viewport Meta Tag",
                "action": "Include <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\"> in <head>.",
            }
        )

    return {
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
        "overview": overview,
        "security": {
            "score": score,
            "assessment": assessment,
            "https_enabled": is_https,
            "tls": tls_info,
            "headers": security_headers,
            "headers_configured_count": present_headers_count,
            "headers_total_count": len(SECURITY_HEADERS_INFO),
            "mixed_content_count": len(mixed_content_urls),
            "cookies": cookies,
        },
        "advantages": advantages,
        "disadvantages": disadvantages,
        "findings": findings,
        "performance": performance,
        "technologies": technologies,
        "privacy": privacy,
        "recommendations": recommendations,
        "disclaimer": (
            "Passive analysis only: SitePulse inspects publicly accessible HTTP responses, TLS certificates, "
            "and HTML metadata without intrusive probing. Passive checks cannot discover every vulnerability "
            "or guarantee that a website is completely secure."
        ),
    }


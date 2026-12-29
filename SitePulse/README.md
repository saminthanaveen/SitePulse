# SitePulse – Website Intelligence & Security Analyzer

SitePulse is a beginner-friendly, passive, non-intrusive web application that inspects publicly accessible websites and generates a clear intelligence and security configuration report.

> **Scope & Ethics Notice:** SitePulse only performs passive, read-only checks of publicly accessible HTTP responses, TLS certificates, and HTML metadata. It does **not** perform intrusive scanning, brute-forcing, exploit testing, or access restricted resources. Passive checks cannot discover every vulnerability or guarantee that a website is completely secure.

---

## Features

- **Website Overview:** Final URL, title, meta description, HTTP status code, response time, accessibility, and redirect chain.
- **Advantages & Disadvantages:** Evidence-based summary of strengths and weaknesses.
- **Security & TLS Inspection:** HTTPS availability, TLS certificate validity/expiry, HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, and `Set-Cookie` security flags.
- **Potential Vulnerabilities / Configuration Weaknesses:** Distinguishes configuration weaknesses, potential risks, and informational findings with severity levels and remediation guidance.
- **Performance Observations:** Basic passive fetch response time, page size, compression, caching headers, and improvement tips.
- **Technology Detection:** Identifies publicly detectable servers, CMS platforms, and frameworks with confidence and evidence.
- **Privacy Observations:** Checks for privacy policy links, cookie attributes, public contact info, and `/.well-known/security.txt`.
- **Dashboard & History:** Interactive report dashboard with charts, checklist, PDF export (Print to PDF), and `localStorage` analysis history.
- **SSRF Protection:** Blocks localhost, private/loopback/link-local IPs, validates DNS resolution, revalidates every redirect hop, restricts schemes to HTTP/HTTPS, and enforces timeouts and response size limits.

---

## Technologies Used

- **Frontend:** HTML5, CSS3, Vanilla JavaScript
- **Backend:** Python 3, Flask, Flask-CORS, Requests, BeautifulSoup4

---

## Folder Structure

```text
SitePulse/
  frontend/
    index.html
    analysis.html
    history.html
    css/
      style.css
      dashboard.css
    js/
      app.js
      analysis.js
      history.js
    assets/
      logo.svg
  backend/
    app.py
    analyzer.py
    requirements.txt
  README.md
```

---

## Installation & Setup

### 1. Open a Terminal in the Project Folder
Navigate to `SitePulse/backend`:
```powershell
cd "$HOME\OneDrive\Desktop\SitePulse\backend"
```
*(Or `cd "$HOME\Desktop\SitePulse\backend"` depending on your Windows Desktop location.)*

### 2. Install Python Dependencies
```powershell
pip install -r requirements.txt
```

### 3. Start the Backend Server
```powershell
python app.py
```
The server starts at `http://127.0.0.1:5000`.

### 4. Open the Frontend
Because `app.py` also serves the frontend, simply open your browser and go to:
```text
http://127.0.0.1:5000
```
*(Alternatively, you can open `frontend/index.html` with a local static server while `backend/app.py` is running.)*

---

## How to Analyze a Website

1. Enter a public website URL such as `https://example.com` on the homepage.
2. Click **Analyze Website**.
3. Review the generated report on the **Analysis Report** dashboard.
4. Click **Download PDF Report** to save or print the report as a PDF.
5. Visit **History** anytime to revisit previous analyses stored in your browser.

---

## How to Compress the Project into a ZIP File (for Emailing)

### Windows File Explorer
1. Go to your **Desktop** and locate the `SitePulse` folder.
2. Right-click the `SitePulse` folder.
3. Select **Compress to... > ZIP file** (Windows 11) or **Send to > Compressed (zipped) folder** (Windows 10).
4. Attach `SitePulse.zip` to your email.

### PowerShell
```powershell
Compress-Archive -Path "$HOME\OneDrive\Desktop\SitePulse" -DestinationPath "$HOME\OneDrive\Desktop\SitePulse.zip"
```


# SentinelShield
SentinelShield – Personal Web Application Firewall (WAF) &amp; Intrusion Prevention System...
hy This Is Unique & World‑Critical
Every day, thousands of websites are hacked via SQL injection, XSS, command injection, etc.

Small developers and startups rarely have enterprise WAFs. SentinelShield fills that gap with a lightweight, self‑hosted, beautiful dashboard that sits in front of any web app and blocks attacks in real time.

Combines Python (Flask) for the reverse proxy, a Java micro‑utility for high‑speed regex pattern matching, and a stunning HTML/CSS dashboard with live charts.

How It Works
You run SentinelShield on port 5000.

It forwards safe requests to your actual web app running on port 8000 (e.g., a demo blog).

Every request is analyzed against patterns for SQLi, XSS, command injection, path traversal.

Malicious requests are blocked, logged, and shown beautifully on the dashboard.

You can see real‑time stats, attack types, and blocked IPs.

🖥️ What You’ll Get
Full Python/Flask WAF engine.

Java class for high‑performance pattern matching (called from Python).

Glassmorphism dashboard with live attack map and charts.

Complete code, ready to copy‑paste, with one‑command setup.

Instructions to test real attacks against it.

sentinel_shield/
├── waf.py                  # Main WAF + dashboard server
├── requirements.txt
├── pattern_checker.java    # Java utility for attack detection
├── pattern_checker.class   # Compiled Java class (after javac)
├── static/
│   ├── css/
│   │   └── style.css
│   └── js/
│       └── dashboard.js
├── templates/
│   ├── base.html
│   ├── login.html          # simple auth to protect dashboard
│   ├── dashboard.html
│   └── blocked.html        # shown to attackers
└── demo_app/               # (optional) vulnerable test app
    └── app.py

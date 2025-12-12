# Bug Bounty Recon Scanner

**Automated attack surface mapper for bug bounty hunters, red teams, and DevSecOps. Discovers exposed admin panels, missing security headers, sensitive files (.env, config, backups), and weak HTTPS configurations across domains. Export-ready JSON/CSV for Burp Suite, Nuclei, and custom workflows.**

## 🎯 What It Does

The Bug Bounty Recon Scanner crawls your target domains and automatically flags **payable vulnerabilities**:

- **Exposed Admin Panels** (`/admin`, `/wp-admin`, `/login`, `/dashboard`) accessible without authentication
- **Missing/Weak Security Headers** (HSTS, CSP, X-Frame-Options, Referrer-Policy)
- **Sensitive File Leaks** (`.env`, `config.json`, `backup.sql`, `.git/HEAD`)
- **HTTPS Misconfigurations** (HTTP sites, weak redirects)
- **Basic XSS Reflection** on forms (non-intrusive probe)

**Perfect for:** HackerOne, Bugcrowd, Intigriti hunters needing fast recon on new invites.

## 🚀 Key Features

| Feature | Description | Bounty Impact |
| :-- | :-- | :-- |
| **50+ Admin Paths** | `/admin`, `/wp-admin`, `/.env`, `/config`, `/backup.sql` | **A1:2025 Broken Access Control** |
| **Header Audit** | HSTS, CSP, XFO, XCTO, Referrer-Policy scoring | **A5:2025 Security Misconfiguration** |
| **Sensitive Detection** | Regex patterns for API keys, DB creds, secrets | **A3:2025 Injection** |
| **Risk Scoring** | 0-100 score per URL with risk tags | Prioritize high-value findings |
| **WAF Bypass** | Residential proxies + stealth crawling | Scan Cloudflare/AWS WAF targets |
| **Export Ready** | JSON/CSV for Burp, Nuclei, Slack alerts | Workflow integration |

## 🎪 Quick Demo

```bash
# Input
{
  "startUrls": ["shopify.com"],
  "maxRequests": 500,
  "checkXSS": true
}

# Output (sample high-risk finding)
{
  "url": "https://shopify.com/admin",
  "riskScore": 85,
  "riskTags": ["exposed_admin", "missing_csp"],
  "headerFindings": {
    "content-security-policy": {"status": "missing", "score": 0}
  }
}
```


## 📋 Input Schema

| Parameter | Type | Description | Default |
| :-- | :-- | :-- | :-- |
| `startUrls` | `array[string]` | **Required**. Domains to scan (`https://target.com`, `*.target.com`) | `[]` |
| `adminPaths` | `array[string]` | Custom admin/sensitive paths | `50+ common paths` |
| `maxDepth` | `integer` | Link crawling depth (0-5) | `2` |
| `maxRequests` | `integer` | Total HTTP requests limit | `500` |
| `checkXSS` | `boolean` | Basic XSS reflection probe | `true` |
| `proxyConfiguration` | `object` | Apify residential proxies | `RESIDENTIAL` |

### Example Inputs

**Single Domain Recon:**

```json
{
  "startUrls": ["https://target.com"],
  "maxRequests": 300,
  "adminPaths": ["/admin", "/.env", "/config"],
  "proxyConfiguration": {
    "useApifyProxy": true,
    "apifyProxyGroups": ["RESIDENTIAL"]
  }
}
```

**Bug Bounty Program Scope:**

```json
{
  "startUrls": [
    "*.shopify.com",
    "shopify.com",
    "partners.shopify.com"
  ],
  "maxRequests": 1000,
  "checkXSS": true
}
```


## 📊 Example Output

```json
[
  {
    "url": "https://target.com/admin",
    "status": 200,
    "type": "admin",
    "isHttps": true,
    "baseUrl": "https://target.com",
    "riskScore": 92,
    "riskTags": ["exposed_admin", "missing_headers", "no_hsts"],
    "headerFindings": {
      "strict-transport-security": {"status": "missing", "score": 0},
      "content-security-policy": {"status": "missing", "score": 0},
      "x-frame-options": {"status": "present", "score": 5}
    },
    "pageFindings": {
      "isAdminOpen": true,
      "adminType": "login_page",
      "isSensitive": false,
      "xssPossible": false
    },
    "timestamp": "2025-12-12T10:24:00Z"
  }
]
```


## 👥 Who Benefits

| Role | Use Case |
| :-- | :-- |
| **Bug Bounty Hunters** | Map attack surface for HackerOne/Bugcrowd invites |
| **Red Teamers** | Engagement scoping + initial foothold discovery |
| **DevSecOps** | Pre-prod hardening audits across staging/prod |
| **Pen Testers** | Quick vuln discovery before Nuclei/ZAP deep scans |
| **SREs** | Monitor 3rd-party vendors for security drift |

## 💰 Pricing \& Cost Calculator

| Scan Size | Approx Cost | Free Tier Coverage |
| :-- | :-- | :-- |
| 100 URLs | \$0.15 | ✅ 33k URLs/month |
| 1k URLs | \$0.33 | ✅ |
| 10k URLs | \$2.50 | ❌ |
| 100k URLs | \$20.00 | ❌ |

**Free tier**: \$5 credits = ~30k URLs/month

## ⚖️ Legal \& Ethical Use

✅ **Authorized targets only:**

- Domains you own
- Bug bounty program scopes
- Authorized pentest engagements
- Your staging/prod environments

❌ **Never scan:**

- Random websites
- Competitor domains
- Without explicit permission

**Rate limited** to 60 req/min with 3 concurrent browsers to respect targets.

## 🔗 Integrations

```
Results → Burp Suite (JSON import)
      → Nuclei (endpoint discovery)
      → Slack/Zapier (high-risk alerts)
      → Google Sheets (team sharing)
      → GitHub Issues (vuln tracking)
```


## 🛠️ File Structure

```
bug_bounty_recon_scanner/
├── .actor/
│   ├── actor.json              # Actor metadata
│   ├── input_schema.json       # Input form schema
│   ├── output_schema.json      # Output validation
│   └── dataset_schema.json     # Dataset views
├── src/
│   └── main.js                 # Crawlee + Playwright core
├── Dockerfile                  # Node + Playwright + Python
├── package.json               # Dependencies
└── README.md                  # This file
```

## 🐛 Troubleshooting

| Issue | Solution |
| :-- | :-- |
| **"No startUrls"** | Input requires at least 1 domain |
| **Proxy blocked** | Use `RESIDENTIAL` group, not `PUBLIC` |
| **Timeout errors** | Reduce `maxConcurrency` to 1-2 |
| **High costs** | Set `maxRequests` limit |

## 📈 Dataset Views

- **High Risk** (`riskScore >= 70`)
- **Exposed Admins** (`riskTags contains "exposed_admin"`)
- **Missing Headers** (`missing_headers` tag)


## 🤝 Support

- **Issues**: Apify Console → Issues tab
- **Discord**: [Apify Community](https://discord.gg/apify)
- **X**: `@iamuendo`
- **Custom requests**: Contact via Apify messaging


## 📜 Changelog

| Version | Date | Changes |
| :-- | :-- | :-- |
| `1.0.0` | 2025-12-12 | Initial release |
| `1.1.0` | Soon™ | Bounty program scope auto-fetch |


***

**Built with ❤️ for the bug bounty community. Happy hunting! 🦠**

*Respect `robots.txt` | Stay legal | Report responsibly*
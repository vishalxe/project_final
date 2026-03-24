"""
PhishGuard RAG - Threat Intelligence Knowledge Base
Comprehensive collection of phishing patterns, brand impersonation rules,
and threat indicators used to populate the RAG vector database.
"""


def get_threat_intelligence():
    """
    Return the full threat intelligence corpus.
    Each entry has: text (for embedding), category, severity, tags.
    """
    entries = []

    # ─── 1. PHISHING TECHNIQUE DESCRIPTIONS ──────────────────────────────
    techniques = [
        {
            "text": "Typosquatting attack: URL contains a deliberate misspelling of a popular brand domain such as paypa1.com, g00gle.com, amaz0n.com, or micros0ft.com to trick users into believing they are visiting the legitimate site",
            "category": "technique",
            "severity": "high",
            "tags": ["typosquatting", "brand-abuse", "homoglyph"],
        },
        {
            "text": "Homograph attack using international domain names: URL uses characters from non-Latin scripts (Cyrillic, Greek) that visually resemble ASCII characters to impersonate legitimate domains",
            "category": "technique",
            "severity": "critical",
            "tags": ["homograph", "IDN", "unicode"],
        },
        {
            "text": "Subdomain abuse: URL places a well-known brand name as a subdomain of an attacker-controlled domain, for example paypal.evil-site.com or google.login-secure.tk",
            "category": "technique",
            "severity": "high",
            "tags": ["subdomain-abuse", "brand-abuse"],
        },
        {
            "text": "URL shortener abuse: Phishing URL is hidden behind a URL shortening service like bit.ly, tinyurl.com, or t.co to obscure the true malicious destination",
            "category": "technique",
            "severity": "medium",
            "tags": ["url-shortener", "obfuscation"],
        },
        {
            "text": "IP address based URL: URL uses a raw IP address instead of a domain name to host the phishing page, avoiding DNS-based detection",
            "category": "technique",
            "severity": "high",
            "tags": ["ip-address", "no-domain"],
        },
        {
            "text": "Long URL obfuscation: URL is excessively long with many subdirectories and parameters to push the actual domain out of the browser's visible address bar",
            "category": "technique",
            "severity": "medium",
            "tags": ["obfuscation", "long-url"],
        },
        {
            "text": "Credential harvesting page: URL path contains login, signin, verify, account, secure, update, or confirm suggesting it mimics a credential entry form",
            "category": "technique",
            "severity": "high",
            "tags": ["credential-harvesting", "login-page"],
        },
        {
            "text": "Urgency and fear-based URL: URL contains words like suspended, locked, urgent, alert, warning, expired, or unauthorized to create a sense of panic",
            "category": "technique",
            "severity": "medium",
            "tags": ["urgency", "social-engineering"],
        },
        {
            "text": "HTTPS impersonation: Phishing site uses HTTPS certificate to appear legitimate while the domain itself is fraudulent",
            "category": "technique",
            "severity": "medium",
            "tags": ["https-abuse", "certificate"],
        },
        {
            "text": "Data URI or JavaScript URL: URL uses data: or javascript: protocol to execute code directly in the browser without navigating to a server",
            "category": "technique",
            "severity": "critical",
            "tags": ["data-uri", "javascript", "xss"],
        },
        {
            "text": "At sign (@) redirect attack: URL contains @ symbol which causes the browser to ignore everything before it and redirect to the attacker's domain",
            "category": "technique",
            "severity": "high",
            "tags": ["at-sign", "redirect"],
        },
        {
            "text": "Double slash redirect: URL contains double slashes (//) in the path which can redirect the browser to an attacker-controlled domain",
            "category": "technique",
            "severity": "medium",
            "tags": ["redirect", "double-slash"],
        },
        {
            "text": "Hex or URL encoding obfuscation: URL uses percent-encoded characters (%20, %2F) excessively to hide the true destination path",
            "category": "technique",
            "severity": "medium",
            "tags": ["encoding", "obfuscation"],
        },
        {
            "text": "Port number abuse: URL specifies a non-standard port number like :8080, :8443, or :3000 to host phishing content on unusual ports",
            "category": "technique",
            "severity": "medium",
            "tags": ["port-abuse", "non-standard"],
        },
        {
            "text": "Query string data exfiltration: URL contains excessive query parameters with encoded data suggesting it is collecting and transmitting stolen information",
            "category": "technique",
            "severity": "high",
            "tags": ["data-exfiltration", "query-string"],
        },
        {
            "text": "Zero-width character injection: URL contains invisible zero-width characters (U+200B, U+FEFF) to bypass text-based URL filters",
            "category": "technique",
            "severity": "critical",
            "tags": ["zero-width", "bypass"],
        },
        {
            "text": "Open redirect exploitation: URL exploits legitimate sites' open redirect vulnerabilities to chain into phishing pages, like google.com/url?q=evil.com",
            "category": "technique",
            "severity": "high",
            "tags": ["open-redirect", "chain"],
        },
        {
            "text": "Punycode domain attack: URL uses Punycode encoding (xn--) to represent international characters that visually resemble trusted domains",
            "category": "technique",
            "severity": "high",
            "tags": ["punycode", "IDN"],
        },
        {
            "text": "Free hosting abuse: Phishing page hosted on free platforms like Weebly, Wix, Google Sites, or GitHub Pages to appear more legitimate",
            "category": "technique",
            "severity": "medium",
            "tags": ["free-hosting", "platform-abuse"],
        },
        {
            "text": "Compromised website: Phishing page injected into a legitimate but compromised website, making the URL appear trustworthy as it uses the original site's domain",
            "category": "technique",
            "severity": "high",
            "tags": ["compromised", "injection"],
        },
    ]

    # ─── 2. BRAND IMPERSONATION PATTERNS ─────────────────────────────────
    brands = {
        "paypal": ["paypa1", "paypal-", "pay-pal", "paypal.", "paypa-l", "paipal", "paypai"],
        "google": ["g00gle", "googl-e", "gogle", "goog1e", "google-", "g0ogle", "gooogle"],
        "amazon": ["amaz0n", "amazon-", "amazn", "amazom", "arnazon", "amazone"],
        "microsoft": ["micros0ft", "microsoft-", "microsft", "mircosoft", "micosoft", "microsoftt"],
        "apple": ["app1e", "apple-", "appie", "applle", "aple", "appel"],
        "facebook": ["faceb00k", "facebook-", "facebok", "faceboook", "facebk"],
        "netflix": ["netfl1x", "netflix-", "netfliix", "netflex", "nettflix"],
        "instagram": ["1nstagram", "instagram-", "instagran", "instgram", "instagrom"],
        "whatsapp": ["whatsap", "whatsapp-", "whattsapp", "whatapp", "whatsaap"],
        "chase": ["chas-e", "chase-", "chasse", "chsae"],
        "bankofamerica": ["bankofamerca", "bank0famerica", "bankofamerica-"],
        "wellsfargo": ["wellsfarg0", "wells-fargo", "wellsfargo-"],
        "linkedin": ["linkedln", "linkedin-", "1inkedin", "linkdin"],
        "twitter": ["tw1tter", "twitter-", "twtter", "twiter"],
        "dropbox": ["dr0pbox", "dropbox-", "dropbx", "dropboox"],
        "adobe": ["ad0be", "adobe-", "adobee", "adob3"],
        "dhl": ["dh1", "dhl-", "dhll", "dh-l"],
        "fedex": ["fed-ex", "fedex-", "f3dex", "fedx"],
        "usps": ["usps-", "u5ps", "uspss"],
        "ups": ["ups-", "u-ps", "upss"],
    }

    for brand, variants in brands.items():
        variants_str = ", ".join(variants)
        entries.append({
            "text": f"Brand impersonation of {brand}: Phishing URLs commonly misspell {brand} domain as variations like {variants_str}. These URLs typically include paths like /login, /verify, /account, /security-alert, or /update-billing combined with the fake brand domain",
            "category": "brand_impersonation",
            "severity": "high",
            "tags": ["brand-abuse", brand, "impersonation"],
        })

    # ─── 3. SUSPICIOUS TLD PATTERNS ──────────────────────────────────────
    suspicious_tlds = [
        {
            "text": "Free TLD phishing: URL uses free top-level domains (.tk, .ml, .ga, .cf, .gq) from Freenom which are heavily abused by phishers due to zero cost and minimal verification",
            "category": "tld_risk",
            "severity": "high",
            "tags": ["free-tld", "freenom"],
        },
        {
            "text": "New gTLD abuse: URL uses newer generic TLDs (.xyz, .top, .club, .online, .site, .info, .buzz, .icu) which have higher phishing rates due to low registration costs",
            "category": "tld_risk",
            "severity": "medium",
            "tags": ["new-gtld", "cheap-tld"],
        },
        {
            "text": "Country-code TLD misuse: URL uses country-code TLDs (.ru, .cn, .br, .cc, .ws) for sites that claim to be from a different country, indicating possible phishing",
            "category": "tld_risk",
            "severity": "medium",
            "tags": ["cctld-misuse", "geo-mismatch"],
        },
        {
            "text": "Legitimate TLD still phishing: URL uses a trusted TLD (.com, .org, .net) but the domain itself is suspicious like secure-login-verify.com or update-your-account.org",
            "category": "tld_risk",
            "severity": "medium",
            "tags": ["trusted-tld", "deceptive-domain"],
        },
    ]

    # ─── 4. URL STRUCTURE ANOMALIES ──────────────────────────────────────
    structure_patterns = [
        {
            "text": "Excessive subdomains: URL has more than 3 subdomains like a.b.c.d.evil.com which is uncommon for legitimate sites and often used to confuse users",
            "category": "structural_anomaly",
            "severity": "high",
            "tags": ["subdomains", "complexity"],
        },
        {
            "text": "Excessive hyphens in domain: Domain contains multiple hyphens like secure-login-verify-account.com which is a strong phishing indicator",
            "category": "structural_anomaly",
            "severity": "high",
            "tags": ["hyphens", "domain"],
        },
        {
            "text": "Very long domain name: Domain exceeds 30 characters, often seen in phishing URLs that try to include brand names in long domains",
            "category": "structural_anomaly",
            "severity": "medium",
            "tags": ["long-domain", "suspicious"],
        },
        {
            "text": "Numeric domain or high digit ratio: Domain contains many digits or is mostly numeric, suggesting it may be auto-generated or disposable",
            "category": "structural_anomaly",
            "severity": "medium",
            "tags": ["numeric", "auto-generated"],
        },
        {
            "text": "Random-looking domain: Domain appears to be a random string of characters with high entropy, typical of algorithmically generated phishing domains (DGA)",
            "category": "structural_anomaly",
            "severity": "high",
            "tags": ["random", "dga", "entropy"],
        },
        {
            "text": "Path contains brand name but domain does not match: URL path mentions a brand like /paypal/login but the domain is unrelated, classic phishing pattern",
            "category": "structural_anomaly",
            "severity": "critical",
            "tags": ["path-brand", "mismatch"],
        },
        {
            "text": "Multiple TLD-like extensions: Domain contains multiple TLD patterns like .com.co.tk suggesting TLD manipulation",
            "category": "structural_anomaly",
            "severity": "high",
            "tags": ["multi-tld", "manipulation"],
        },
        {
            "text": "Embedded credentials in URL: URL contains username:password@ format attempting to display a trusted domain while redirecting elsewhere",
            "category": "structural_anomaly",
            "severity": "critical",
            "tags": ["embedded-creds", "at-sign"],
        },
        {
            "text": "URL uses HTTP instead of HTTPS for a sensitive page: Login, banking, or account pages served over unencrypted HTTP connection",
            "category": "structural_anomaly",
            "severity": "high",
            "tags": ["no-https", "insecure"],
        },
        {
            "text": "File extension abuse: URL ends with suspicious file extensions like .php, .cgi, .asp for pages that should be HTML, or .exe, .zip suggesting malware download",
            "category": "structural_anomaly",
            "severity": "medium",
            "tags": ["file-extension", "malware"],
        },
    ]

    # ─── 5. KNOWN PHISHING URL PATTERNS (templates) ──────────────────────
    phishing_url_patterns = [
        {"text": "http://paypal-verify-account.tk/login/secure", "category": "phishing_url", "severity": "critical", "tags": ["paypal", "credential"]},
        {"text": "http://secure-amazon-update.ml/billing", "category": "phishing_url", "severity": "critical", "tags": ["amazon", "billing"]},
        {"text": "http://apple-id-locked.ga/unlock", "category": "phishing_url", "severity": "critical", "tags": ["apple", "locked"]},
        {"text": "http://microsoft-security-alert.cf/verify", "category": "phishing_url", "severity": "critical", "tags": ["microsoft", "security"]},
        {"text": "http://google-security-warning.gq/alert", "category": "phishing_url", "severity": "critical", "tags": ["google", "warning"]},
        {"text": "http://netflix-billing-update.xyz/payment", "category": "phishing_url", "severity": "critical", "tags": ["netflix", "billing"]},
        {"text": "http://facebook-security.tk/verify-account", "category": "phishing_url", "severity": "critical", "tags": ["facebook", "verify"]},
        {"text": "http://instagram-support.ml/help-center", "category": "phishing_url", "severity": "critical", "tags": ["instagram", "support"]},
        {"text": "http://whatsapp-verify.ga/confirm-number", "category": "phishing_url", "severity": "critical", "tags": ["whatsapp", "confirm"]},
        {"text": "http://chase-online-verify.club/login", "category": "phishing_url", "severity": "critical", "tags": ["chase", "banking"]},
        {"text": "http://wellsfargo-secure.top/account-verify", "category": "phishing_url", "severity": "critical", "tags": ["wellsfargo", "banking"]},
        {"text": "http://bankofamerica-alert.xyz/security", "category": "phishing_url", "severity": "critical", "tags": ["bankofamerica", "alert"]},
        {"text": "http://linkedin-verify-email.tk/confirm", "category": "phishing_url", "severity": "critical", "tags": ["linkedin", "email"]},
        {"text": "http://dhl-package-tracking.ga/track", "category": "phishing_url", "severity": "critical", "tags": ["dhl", "delivery"]},
        {"text": "http://fedex-delivery-update.cf/schedule", "category": "phishing_url", "severity": "critical", "tags": ["fedex", "delivery"]},
        {"text": "http://192.168.1.100/paypal/login.php", "category": "phishing_url", "severity": "critical", "tags": ["ip-address", "paypal"]},
        {"text": "http://192.168.33.44:8080/secure/verify.html", "category": "phishing_url", "severity": "critical", "tags": ["ip-address", "port"]},
        {"text": "http://secure.update.account.verify.billing.support.evil.com/login", "category": "phishing_url", "severity": "critical", "tags": ["excessive-subdomains"]},
        {"text": "http://your-account-has-been-locked.net/verify", "category": "phishing_url", "severity": "critical", "tags": ["urgency", "social-engineering"]},
        {"text": "http://click-here-to-verify-your-identity.org/confirm", "category": "phishing_url", "severity": "critical", "tags": ["social-engineering"]},
        {"text": "http://www.micros0ft-security-update.com/verify", "category": "phishing_url", "severity": "critical", "tags": ["microsoft", "typosquatting"]},
        {"text": "http://paypa1.com.verification.tk/update", "category": "phishing_url", "severity": "critical", "tags": ["paypal", "typosquatting"]},
        {"text": "http://arnazon.com/account/verify-billing", "category": "phishing_url", "severity": "critical", "tags": ["amazon", "typosquatting"]},
        {"text": "http://dropbox.com.file-shared.ml/download", "category": "phishing_url", "severity": "critical", "tags": ["dropbox", "subdomain-abuse"]},
        {"text": "http://login-office365.top/microsoft/auth", "category": "phishing_url", "severity": "critical", "tags": ["microsoft", "office365"]},
    ]

    # ─── 6. LEGITIMATE URL CHARACTERISTICS ───────────────────────────────
    legitimate_patterns = [
        {
            "text": "Legitimate URL characteristics: Short domain, uses HTTPS, well-known TLD (.com, .org, .net, .edu, .gov), no excessive subdomains, no urgent language in path, clean structure",
            "category": "legitimate_pattern",
            "severity": "info",
            "tags": ["legitimate", "benign"],
        },
        {
            "text": "Legitimate Google URL: google.com with paths like /search, /maps, /drive, /mail, /docs - clean structure, HTTPS, no suspicious parameters",
            "category": "legitimate_pattern",
            "severity": "info",
            "tags": ["legitimate", "google"],
        },
        {
            "text": "Legitimate Amazon URL: amazon.com or regional variants like amazon.co.uk, amazon.de with paths like /dp/, /gp/, /s - follows standard e-commerce URL patterns",
            "category": "legitimate_pattern",
            "severity": "info",
            "tags": ["legitimate", "amazon"],
        },
        {
            "text": "Legitimate GitHub URL: github.com with paths following /user/repo pattern, uses HTTPS, clean structure with no obfuscation",
            "category": "legitimate_pattern",
            "severity": "info",
            "tags": ["legitimate", "github"],
        },
        {
            "text": "Legitimate banking URL: Major banks use their official domain (chase.com, wellsfargo.com) with HTTPS and paths like /online, /login, /account",
            "category": "legitimate_pattern",
            "severity": "info",
            "tags": ["legitimate", "banking"],
        },
        {
            "text": "Legitimate educational URL: Uses .edu TLD or recognized educational domains like coursera.org, with clean paths for courses and content",
            "category": "legitimate_pattern",
            "severity": "info",
            "tags": ["legitimate", "education"],
        },
        {
            "text": "Legitimate government URL: Uses .gov TLD, official government domains, clean structure with HTTPS and proper certificates",
            "category": "legitimate_pattern",
            "severity": "info",
            "tags": ["legitimate", "government"],
        },
    ]

    # ─── 7. PHISHING CAMPAIGN PATTERNS ───────────────────────────────────
    campaigns = [
        {
            "text": "COVID-19 themed phishing: URLs themed around pandemic relief, vaccine registration, health alerts, stimulus checks, or WHO notifications targeting public fear",
            "category": "campaign",
            "severity": "high",
            "tags": ["covid", "pandemic", "health"],
        },
        {
            "text": "Tax season phishing: URLs impersonating IRS, HMRC, or tax filing services during tax season with themes of refund, audit, or tax return",
            "category": "campaign",
            "severity": "high",
            "tags": ["tax", "irs", "season"],
        },
        {
            "text": "Delivery notification phishing: URLs impersonating DHL, FedEx, USPS, UPS with fake package tracking, delivery reschedule, or customs payment themes",
            "category": "campaign",
            "severity": "high",
            "tags": ["delivery", "shipping", "tracking"],
        },
        {
            "text": "Account suspension phishing: URLs claiming user's account on a service has been suspended, locked, or compromised requiring immediate verification",
            "category": "campaign",
            "severity": "high",
            "tags": ["suspension", "account", "urgency"],
        },
        {
            "text": "Prize or lottery phishing: URLs promising lottery winnings, free iPhones, gift cards, or exclusive deals requiring personal information to claim",
            "category": "campaign",
            "severity": "medium",
            "tags": ["prize", "lottery", "scam"],
        },
        {
            "text": "Job offer phishing: URLs with fake job postings, recruitment from well-known companies, or remote work offers that require upfront payment or personal details",
            "category": "campaign",
            "severity": "medium",
            "tags": ["job", "recruitment", "employment"],
        },
    ]

    # Combine all entries
    for entry in techniques:
        entries.append(entry)
    for entry in suspicious_tlds:
        entries.append(entry)
    for entry in structure_patterns:
        entries.append(entry)
    for entry in phishing_url_patterns:
        entries.append(entry)
    for entry in legitimate_patterns:
        entries.append(entry)
    for entry in campaigns:
        entries.append(entry)

    return entries


# ─── BRAND REGISTRY ──────────────────────────────────────────────────────
# Used for real-time brand impersonation detection
BRAND_REGISTRY = {
    "paypal":          {"domain": "paypal.com",          "keywords": ["pay", "billing", "transaction"]},
    "google":          {"domain": "google.com",          "keywords": ["search", "gmail", "drive", "account"]},
    "amazon":          {"domain": "amazon.com",          "keywords": ["order", "shipping", "prime", "cart"]},
    "microsoft":       {"domain": "microsoft.com",       "keywords": ["office", "outlook", "azure", "teams"]},
    "apple":           {"domain": "apple.com",           "keywords": ["icloud", "itunes", "iphone", "appstore"]},
    "facebook":        {"domain": "facebook.com",        "keywords": ["social", "friend", "post", "messenger"]},
    "netflix":         {"domain": "netflix.com",         "keywords": ["stream", "watch", "subscription", "billing"]},
    "instagram":       {"domain": "instagram.com",       "keywords": ["photo", "story", "follow", "message"]},
    "linkedin":        {"domain": "linkedin.com",        "keywords": ["job", "connect", "network", "profile"]},
    "twitter":         {"domain": "twitter.com",         "keywords": ["tweet", "follow", "social"]},
    "chase":           {"domain": "chase.com",           "keywords": ["banking", "account", "card", "wire"]},
    "wellsfargo":      {"domain": "wellsfargo.com",      "keywords": ["banking", "account", "wire", "transfer"]},
    "bankofamerica":   {"domain": "bankofamerica.com",   "keywords": ["banking", "account", "boa"]},
    "dropbox":         {"domain": "dropbox.com",         "keywords": ["file", "share", "upload", "cloud"]},
    "dhl":             {"domain": "dhl.com",             "keywords": ["delivery", "package", "tracking", "ship"]},
    "fedex":           {"domain": "fedex.com",           "keywords": ["delivery", "package", "tracking", "ship"]},
    "usps":            {"domain": "usps.com",            "keywords": ["mail", "package", "delivery", "tracking"]},
    "adobe":           {"domain": "adobe.com",           "keywords": ["pdf", "creative", "cloud", "sign"]},
    "discord":         {"domain": "discord.com",         "keywords": ["server", "chat", "nitro", "invite"]},
    "whatsapp":        {"domain": "whatsapp.com",        "keywords": ["message", "chat", "call", "group"]},
}

# ─── STATIC WHITELIST ────────────────────────────────────────────────────
WHITELISTED_DOMAINS = {
    "google.com", "gmail.com", "youtube.com", "github.com", "gitlab.com",
    "amazon.com", "amazon.co.uk", "amazon.de", "amazon.in",
    "microsoft.com", "live.com", "outlook.com", "office.com",
    "apple.com", "icloud.com", "facebook.com", "instagram.com",
    "twitter.com", "x.com", "linkedin.com", "reddit.com",
    "wikipedia.org", "stackoverflow.com", "paypal.com", "stripe.com",
    "chase.com", "wellsfargo.com", "bankofamerica.com",
    "ebay.com", "etsy.com", "shopify.com", "walmart.com",
    "dropbox.com", "zoom.us", "slack.com", "discord.com",
    "notion.so", "figma.com", "canva.com", "netflix.com",
    "spotify.com", "medium.com", "dev.to", "vercel.app",
    "cloudflare.com", "heroku.com", "netlify.com",
    "coursera.org", "udemy.com", "edx.org", "khanacademy.org",
    "naukri.com", "indeed.com", "glassdoor.com",
    "whatsapp.com", "telegram.org", "signal.org",
}

"""
PhishGuard RAG - Explanation Generator
Produces human-readable explanations for detection results.
"""

from typing import Dict, List


class Explainer:
    """Generate clear, actionable explanations for phishing detection results."""

    # ─── SEVERITY BADGES ──────────────────────────────────────────────────
    SEVERITY_EMOJI = {
        "critical": "🔴",
        "high": "🟠",
        "medium": "🟡",
        "low": "🟢",
        "info": "ℹ️",
    }

    def generate(self, url: str, detection: Dict) -> Dict:
        """
        Generate a full explanation for a detection result.

        Args:
            url: The analysed URL
            detection: The full detection result dict

        Returns:
            Dict with summary, reasons, risk_factors, and recommendation
        """
        is_phishing = detection["is_phishing"]
        score = detection["final_score"]
        features = detection.get("features", {})
        retrieved = detection.get("retrieved_patterns", [])
        scores = detection.get("component_scores", {})

        reasons = []
        risk_factors = []

        # ─── 1. Analyse retrieval matches ────────────────────────────
        phishing_matches = [
            r for r in retrieved if r["category"] != "legitimate_pattern"
        ]
        legit_matches = [
            r for r in retrieved if r["category"] == "legitimate_pattern"
        ]

        if phishing_matches:
            top = phishing_matches[0]
            reasons.append({
                "signal": "Pattern Match",
                "detail": f"Closely matches known threat pattern: \"{top['text'][:120]}...\"",
                "severity": top["severity"],
                "score": top["similarity"],
            })

        # ─── 2. Feature-based reasons ────────────────────────────────
        if features.get("has_suspicious_tld"):
            reasons.append({
                "signal": "Suspicious TLD",
                "detail": "Uses a top-level domain commonly associated with phishing (e.g. .tk, .ml, .xyz)",
                "severity": "high",
                "score": 0.85,
            })

        if features.get("brand_mismatch"):
            reasons.append({
                "signal": "Brand Impersonation",
                "detail": "URL mentions a known brand but the domain does not belong to that brand",
                "severity": "critical",
                "score": 0.95,
            })

        if features.get("brand_in_subdomain"):
            reasons.append({
                "signal": "Subdomain Abuse",
                "detail": "Brand name embedded as a subdomain of an unrelated domain",
                "severity": "high",
                "score": 0.8,
            })

        if features.get("has_ip_address"):
            reasons.append({
                "signal": "IP-Based URL",
                "detail": "URL uses a raw IP address instead of a domain name",
                "severity": "high",
                "score": 0.8,
            })

        if features.get("has_at_symbol"):
            reasons.append({
                "signal": "@ Symbol Redirect",
                "detail": "URL contains @ which can trick browsers into ignoring the preceding text",
                "severity": "high",
                "score": 0.85,
            })

        if features.get("num_phishing_keywords", 0) >= 2:
            reasons.append({
                "signal": "Suspicious Keywords",
                "detail": "URL path contains multiple credential/security-related keywords (login, verify, secure, etc.)",
                "severity": "medium",
                "score": 0.65,
            })

        if features.get("is_http") and not features.get("is_https"):
            risk_factors.append("No HTTPS encryption")

        if features.get("num_subdomains", 0) > 2:
            risk_factors.append(f"Excessive subdomains ({int(features['num_subdomains'])})")

        if features.get("domain_entropy", 0) > 4.0:
            risk_factors.append("Domain appears randomly generated")

        if features.get("url_length", 0) > 100:
            risk_factors.append("Unusually long URL")

        if features.get("domain_hyphens", 0) > 2:
            risk_factors.append("Excessive hyphens in domain")

        if features.get("is_shortened"):
            risk_factors.append("Uses URL shortening service")

        if features.get("has_port"):
            risk_factors.append("Non-standard port number in URL")

        # ─── 3. Positive signals ─────────────────────────────────────
        if features.get("is_whitelisted"):
            reasons = [{
                "signal": "Whitelisted Domain",
                "detail": "This domain is in the trusted whitelist of known legitimate sites",
                "severity": "info",
                "score": 1.0,
            }]
            risk_factors = []

        if legit_matches and not is_phishing:
            reasons.append({
                "signal": "Legitimate Pattern",
                "detail": f"Matches known legitimate URL pattern with {legit_matches[0]['similarity']:.0%} similarity",
                "severity": "info",
                "score": legit_matches[0]["similarity"],
            })

        # ─── 4. Build summary ────────────────────────────────────────
        if features.get("is_whitelisted"):
            summary = "✅ This URL belongs to a known, trusted domain."
            recommendation = "Safe to proceed — this is a verified legitimate website."
            risk_level = "none"
        elif is_phishing and score > 0.8:
            summary = "🚨 HIGH RISK — This URL exhibits multiple strong phishing indicators."
            recommendation = "Do NOT click or enter any information. Close the page immediately."
            risk_level = "critical"
        elif is_phishing and score > 0.6:
            summary = "⚠️ SUSPICIOUS — This URL shows several phishing characteristics."
            recommendation = "Exercise extreme caution. Verify the URL manually before proceeding."
            risk_level = "high"
        elif is_phishing:
            summary = "⚠️ POTENTIALLY UNSAFE — Some phishing indicators detected."
            recommendation = "Be cautious. Verify the sender and URL authenticity before interacting."
            risk_level = "medium"
        elif score > 0.3:
            summary = "🟡 LOW RISK — Minor suspicious elements found, but likely safe."
            recommendation = "Probably safe, but stay vigilant for any unusual behavior."
            risk_level = "low"
        else:
            summary = "✅ SAFE — No significant phishing indicators detected."
            recommendation = "This URL appears to be legitimate. Safe to proceed."
            risk_level = "none"

        # Sort reasons by score
        reasons.sort(key=lambda r: r["score"], reverse=True)

        return {
            "summary": summary,
            "recommendation": recommendation,
            "risk_level": risk_level,
            "reasons": reasons[:5],        # Top 5 reasons
            "risk_factors": risk_factors,   # Additional risk factors
            "component_scores": scores,
        }

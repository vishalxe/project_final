"""Quick test - write results to file."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from src.rag_detector import RAGDetector

detector = RAGDetector()

test_urls = [
    ("https://www.google.com", False),
    ("https://www.amazon.com", False),
    ("https://github.com/user/repo", False),
    ("https://www.linkedin.com/in/user", False),
    ("http://paypal-verify-account.tk/login/secure", True),
    ("http://www.micros0ft-security-update.com/verify", True),
    ("http://192.168.1.100/paypal/login.php", True),
    ("http://apple-id-locked.ga/unlock", True),
    ("http://netflix-billing-update.xyz/payment", True),
    ("http://secure-amazon-billing-update.ml/payment", True),
]

lines = []
lines.append("=" * 90)
lines.append("  PhishGuard RAG Detection Results")
lines.append("=" * 90)

correct = 0
total = len(test_urls)

for url, expected_phish in test_urls:
    r = detector.detect(url)
    pred_phish = r["is_phishing"]
    status = "PHISH" if pred_phish else "SAFE"
    marker = "[!]" if pred_phish else "[+]"
    score = r["final_score"]
    latency = r["latency_ms"]

    if pred_phish == expected_phish:
        correct += 1

    cs = r["component_scores"]
    exp = r.get("explanation", {})
    top_reason = ""
    if exp.get("reasons"):
        top = exp["reasons"][0]
        top_reason = f"  >> {top['signal']}: {top['detail'][:80]}"

    lines.append(f"  {marker} {status:<5} {score:>6.1%}  {latency:>6.1f}ms  {url}")
    lines.append(f"     R={cs['retrieval']:.2f}  F={cs['feature']:.2f}  B={cs['brand']:.2f}  P={cs['pattern']:.2f}")
    if top_reason:
        lines.append(top_reason)
    lines.append("")

lines.append("=" * 90)
lines.append(f"  Accuracy: {correct}/{total} ({correct/total*100:.0f}%)")
lines.append("=" * 90)

with open("test_results.txt", "w", encoding="utf-8") as f:
    f.write("\n".join(lines))

print(f"Results written to test_results.txt ({correct}/{total} correct)")

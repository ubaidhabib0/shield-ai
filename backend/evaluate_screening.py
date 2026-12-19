"""Reproducible synthetic screening evaluation; never sends network requests.

Labels describe fictional scenarios, not real-world reputation. This small
fixture demonstrates false positives and negatives and is not a production
accuracy benchmark. All hosts are reserved examples.
"""
from main import analyze
from message import analyze_message

CASES = (
    ("url", "https://example.org/news", False),
    ("url", "https://example.org/account", False),
    ("url", "http://example.org/archive", False),
    ("url", "https://secure.example.org/login", False),
    ("url", "http://example.org@192.0.2.7/verify", True),
    ("url", "https://xn--sample.example/verify", True),
    ("url", "https://example.invalid/notice", True),  # deliberately low-signal
    ("url", "http://192.0.2.9/secure", True),
    ("message", "The workshop starts tomorrow at 10.", False),
    ("message", "Never share your password or verification code.", False),
    ("message", "Please read the handbook https://example.org/guide", False),
    ("message", "An urgent reminder to update the community schedule.", False),
    ("message", "Urgent: send your password and verification code now.", True),
    ("message", "Claim reward now and pay a processing fee.", True),
    ("message", "Please check the attachment from our office.", True),  # deliberately low-signal
    ("message", "Final notice: buy gift cards and send your PIN.", True),
)


def evaluate(threshold):
    if not 0 <= threshold <= 100:
        raise ValueError("threshold must be between 0 and 100")
    counts = dict(tp=0, fp=0, tn=0, fn=0)
    for kind, value, expected in CASES:
        score = (analyze(value) if kind == "url" else analyze_message(value))["score"]
        predicted = score >= threshold
        counts["tp" if expected and predicted else
               "fn" if expected else "fp" if predicted else "tn"] += 1
    tp, fp, tn, fn = (counts[k] for k in ("tp", "fp", "tn", "fn"))
    return {**counts,
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
            "false_positive_rate": fp / (fp + tn) if fp + tn else None}


if __name__ == "__main__":
    import json
    print(json.dumps({"scope": "synthetic scenarios only; not a detection accuracy claim",
                      "cases": len(CASES),
                      "thresholds": {str(t): evaluate(t) for t in (20, 40, 60, 80)}},
                     indent=2))

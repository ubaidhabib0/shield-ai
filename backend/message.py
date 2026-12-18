"""Local text risk signals; never follow links or store message content."""
import re
from datetime import datetime, timezone

RULES = (
    (25, r"\b(otp|one.time password|verification code|pin|password|seed phrase)\b", "Requests credentials or verification information."),
    (20, r"\b(urgent|immediately|final notice|within \d+ hours?|act now)\b", "Uses time pressure or urgency."),
    (20, r"\b(winner|won|prize|lottery|free gift|claim reward)\b", "Promises a prize or reward."),
    (20, r"\b(wire transfer|gift cards?|crypto|bitcoin|processing fee|advance fee)\b", "Mentions potentially risky payment methods or fees."),
    (15, r"https?://\S+", "Includes an external link. Inspect its actual destination."),
)
def analyze_message(text):
    if not text.strip() or len(text)>4000: raise ValueError("Enter a message of up to 4,000 characters.")
    matches = [(n,m) for n,p,m in RULES if re.search(p,text,re.I)]
    return {"url":"Message (content not retained)", "score":min(100,sum(n for n,_ in matches)),
            "signals":[m for _,m in matches], "timestamp":datetime.now(timezone.utc).isoformat(), "engine":"Message rules"}

import tkinter as tk
from urllib.parse import urlparse
import re#regular expression

# ---------------- WHITELIST ----------------
WHITELIST = [
    "google.com",
    "amazon.com",
    "microsoft.com",
    "apple.com",
    "github.com",
    "openai.com"
]

# ------------- HELPER FUNCTIONS -------------

def is_ip_address(domain):
    ip_pattern = r"^\d{1,3}(\.\d{1,3}){3}$"#way of representing ip address like 444.444.444etc
    return re.match(ip_pattern, domain)

def is_whitelisted(domain):
    for trusted in WHITELIST:
        if domain.endswith(trusted):
            return True
    return False

# ------------- MAIN CHECK FUNCTION -----------

def check_url():
    url = entry.get().strip()
    result_label.config(text="", fg="black")

    if not url:
        result_label.config(text="⚠ Please enter a URL", fg="orange")
        return

    parsed_url = urlparse(url)
    domain = parsed_url.netloc
    risk_score = 0
    reasons = []

    # -------- WHITELIST CHECK (HIGHEST PRIORITY) --------
    if is_whitelisted(domain):
        result_label.config(
            text="✅ SAFE (Trusted / Whitelisted Website)",
            fg="green"
        )
        return

    suspicious_words = ["login", "verify", "free", "bank", "account", "password"]

    # HTTPS check
    if not url.startswith("https://"):
        risk_score += 3
        reasons.append("No HTTPS detected")

    # Suspicious keyword check
    for word in suspicious_words:
        if word in url.lower():
            risk_score += 2
            reasons.append(f"Suspicious keyword: {word}")

    # URL length check
    if len(url) > 75:
        risk_score += 1
        reasons.append("Very long URL")

    # IP address check
    if is_ip_address(domain):
        risk_score += 3
        reasons.append("IP address used instead of domain")

    # -------- FINAL DECISION --------
    if risk_score >= 5:
        result_label.config(
            text=f"🚨 PHISHING WEBSITE\n\nRisk Score: {risk_score}\n\nReasons:\n- " +
                 "\n- ".join(reasons),
            fg="red"
        )
    else:
        result_label.config(
            text=f"✅ SAFE WEBSITE\n\nRisk Score: {risk_score}",
            fg="green"
        )

# ---------------- GUI SETUP -----------------

window = tk.Tk()
window.title("Phishing Website Detector")
window.geometry("560x380")
window.resizable(False, False)

title = tk.Label(
    window,
    text="Phishing URL Detector",
    font=("Arial", 18, "bold")
)
title.pack(pady=10)

subtitle = tk.Label(
    window,
    text="Enter a website URL to check if it is safe",
    font=("Arial", 11)
)
subtitle.pack()

entry = tk.Entry(window, width=65, font=("Arial", 11))
entry.pack(pady=12)

check_button = tk.Button(
    window,
    text="Check Website",
    font=("Arial", 12),
    width=18,
    command=check_url
)
check_button.pack(pady=10)

result_label = tk.Label(
    window,
    text="",
    font=("Arial", 11),
    wraplength=520,
    justify="left"
)
result_label.pack(pady=20)

window.mainloop()

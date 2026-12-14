import ipaddress
import re
from urllib.parse import urlparse

from flask import Flask, redirect, render_template, request, url_for

import database

app = Flask(__name__)

# Initialize SQLite database automatically when the application starts
database.init_db()

# Predefined list of common URL-shortening domains
SHORTENER_DOMAINS = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
    "tiny.cc",
    "rebrand.ly",
]

# Predefined message rules: each rule checks for a list of phrases and adds fixed points
MESSAGE_RULES = [
    {
        "name": "Requests for Passwords, PINs, or OTPs",
        "points": 30,
        "keywords": [
            "otp",
            "one time password",
            "one-time password",
            "password",
            "passcode",
            "pin",
            "atm pin",
            "upi pin",
            "cvv",
            "security code",
            "verification code",
            "share code",
            "send code",
        ],
        "explanation": (
            "The message appears to ask for a password, PIN, CVV, or One-Time Password (OTP). "
            "Legitimate organizations never ask users to share confidential codes or passwords."
        ),
    },
    {
        "name": "Requests for Banking or Card Details",
        "points": 25,
        "keywords": [
            "bank account",
            "account number",
            "credit card",
            "debit card",
            "card number",
            "routing number",
            "ifsc",
            "netbanking",
            "net banking",
            "banking details",
            "card details",
            "sort code",
        ],
        "explanation": (
            "The message mentions sensitive banking or card information. "
            "Scammers often ask users to enter or reply with financial details under false pretenses."
        ),
    },
    {
        "name": "Account Suspension or Deactivation Threats",
        "points": 20,
        "keywords": [
            "account suspended",
            "account will be suspended",
            "account blocked",
            "account locked",
            "account closed",
            "will be closed",
            "will be deactivated",
            "deactivated",
            "restricted",
            "kyc expired",
            "kyc pending",
            "update kyc",
            "verify your account",
        ],
        "explanation": (
            "The message warns that an account may be suspended, blocked, or closed. "
            "Threatening account loss is a common tactic to pressure victims into acting quickly."
        ),
    },
    {
        "name": "Requests for Payments or Money Transfers",
        "points": 20,
        "keywords": [
            "pay now",
            "pay immediately",
            "send money",
            "wire transfer",
            "gift card",
            "processing fee",
            "registration fee",
            "refund fee",
            "transfer funds",
            "make payment",
            "bitcoin",
            "crypto",
            "upi payment",
            "clear dues",
        ],
        "explanation": (
            "The message asks for money, fees, gift cards, or cryptocurrency transfers. "
            "Unsolicited payment requests are a major red flag in SMS and email scams."
        ),
    },
    {
        "name": "Prize, Lottery, or Reward Claims",
        "points": 20,
        "keywords": [
            "won a prize",
            "you won",
            "lottery",
            "jackpot",
            "lucky draw",
            "cash prize",
            "free gift",
            "selected as winner",
            "claim your prize",
            "claim your reward",
            "inheritance",
            "congratulations",
        ],
        "explanation": (
            "The message claims you won a prize, lottery, or unexpected reward. "
            "Fake giveaways are frequently used to steal personal data or collect advance fees."
        ),
    },
    {
        "name": "Urgent or Threatening Language",
        "points": 15,
        "keywords": [
            "urgent",
            "immediately",
            "act now",
            "final warning",
            "last chance",
            "expire today",
            "expires today",
            "within 24 hours",
            "legal action",
            "arrest",
            "police",
            "penalty",
            "deadline",
        ],
        "explanation": (
            "The message uses urgent deadlines or threats of penalties and legal action. "
            "Creating panic reduces the chance that a user pauses to verify the message."
        ),
    },
    {
        "name": "Requests to Click Links Immediately",
        "points": 15,
        "keywords": [
            "click here",
            "click the link",
            "click below",
            "tap here",
            "follow this link",
            "open this link",
            "visit link",
            "verify now",
            "login here",
            "log in here",
        ],
        "explanation": (
            "The message pushes the reader to click a link right away. "
            "Attackers often embed lookalike links to capture login credentials."
        ),
    },
    {
        "name": "Suspicious Phishing Phrases",
        "points": 15,
        "keywords": [
            "unusual activity",
            "unauthorized login",
            "security alert",
            "confirm your identity",
            "dear customer",
            "dear user",
            "verify immediately",
            "update your details",
            "refund available",
            "tax refund",
        ],
        "explanation": (
            "The message contains generic greetings or security-alert phrases commonly found "
            "in mass phishing templates."
        ),
    },
]

# Keywords commonly abused inside phishing URLs
SUSPICIOUS_URL_WORDS = [
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "update",
    "secure",
    "account",
    "banking",
    "bank",
    "password",
    "otp",
    "confirm",
    "wallet",
    "reward",
    "prize",
    "urgent",
    "suspended",
    "claim",
    "free",
]


def find_matching_keywords(text_lower, keywords):
    """Return a list of predefined keywords found as whole words/phrases in text_lower."""
    matches = []
    for phrase in keywords:
        pattern = r"\b" + re.escape(phrase) + r"\b"
        if re.search(pattern, text_lower):
            matches.append(phrase)
    return matches


def calculate_risk_score(indicators):
    """Sum indicator points and cap the total score at 100."""
    total_points = sum(item["points"] for item in indicators)
    return min(total_points, 100)


def get_risk_level(score):
    """Map numeric risk score (0-100) to Low, Medium, or High Risk."""
    if score <= 29:
        return "Low Risk"
    if score <= 59:
        return "Medium Risk"
    return "High Risk"


def analyze_message(text):
    """
    Analyze a text message or email using predefined Python rules.
    Returns a dictionary with score, risk level, and detected indicators.
    """
    text_lower = text.lower()
    indicators = []

    # 1. Check keyword-based message rules
    for rule in MESSAGE_RULES:
        matched = find_matching_keywords(text_lower, rule["keywords"])
        if matched:
            indicators.append(
                {
                    "name": rule["name"],
                    "points": rule["points"],
                    "matched": matched,
                    "explanation": rule["explanation"],
                }
            )

    # 2. Check for suspicious shortened links inside the message text
    found_shorteners = []
    for domain in SHORTENER_DOMAINS:
        pattern = r"(?:https?://|www\.|\b)" + re.escape(domain) + r"(?:/|\b)"
        if re.search(pattern, text_lower):
            found_shorteners.append(domain)

    if found_shorteners:
        indicators.append(
            {
                "name": "Suspicious Shortened Link in Message",
                "points": 20,
                "matched": found_shorteners,
                "explanation": (
                    "The message includes a URL-shortening service. Shortened links conceal "
                    "the real destination website, making it harder to verify before clicking."
                ),
            }
        )

    # 3. Check for excessive urgency formatting (multiple exclamation marks or ALL CAPS words)
    all_caps_words = re.findall(r"\b[A-Z]{4,}\b", text)
    # Exclude common harmless acronyms like HTTP or HTTPS
    ignored_caps = {"HTTP", "HTTPS", "HTML"}
    shouting_words = [word for word in all_caps_words if word not in ignored_caps]
    exclamation_groups = text.count("!!")

    if len(shouting_words) >= 2 or exclamation_groups >= 1 or text.count("!") >= 3:
        details = []
        if shouting_words:
            details.append(f"ALL-CAPS words ({', '.join(shouting_words[:4])})")
        if exclamation_groups >= 1 or text.count("!") >= 3:
            details.append("Multiple exclamation marks (!)")
        indicators.append(
            {
                "name": "Excessive Urgency Formatting",
                "points": 10,
                "matched": details,
                "explanation": (
                    "The message uses heavy capitalization or repeated exclamation marks to "
                    "create emotional pressure and rush the reader."
                ),
            }
        )

    risk_score = calculate_risk_score(indicators)
    risk_level = get_risk_level(risk_score)

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "indicators": indicators,
    }


def is_ip_address(hostname):
    """Return True if the hostname is an IPv4 or IPv6 address."""
    cleaned = hostname.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def validate_url_input(raw_url):
    """
    Validate that the submitted string looks like a URL for local inspection.
    Returns (is_valid, error_message).
    """
    if not raw_url:
        return False, "Please enter a URL to analyze."

    if any(char.isspace() for char in raw_url):
        return False, "URLs cannot contain spaces. Please enter a valid web address (e.g., https://example.com)."

    has_scheme = "://" in raw_url
    url_to_parse = raw_url if has_scheme else "http://" + raw_url
    parsed = urlparse(url_to_parse)
    hostname = parsed.hostname

    if not hostname:
        return False, "Could not detect a valid domain name or IP address in that URL."

    if "." not in hostname and not is_ip_address(hostname) and hostname != "localhost":
        return False, "Please enter a complete domain or URL (e.g., https://example.com)."

    return True, None


def analyze_url(raw_url):
    """
    Perform strictly local, string-based inspection of a URL.
    Never visits, opens, or fetches the submitted URL.
    """
    has_scheme = "://" in raw_url
    url_to_parse = raw_url if has_scheme else "http://" + raw_url
    parsed = urlparse(url_to_parse)

    scheme = parsed.scheme.lower() if has_scheme else ""
    hostname = (parsed.hostname or "").lower()
    url_lower = raw_url.lower()
    indicators = []

    # 1. Check whether HTTPS is present
    if scheme != "https":
        if not has_scheme:
            detail = "No 'https://' prefix provided"
        else:
            detail = f"Uses '{scheme}://' instead of 'https://'"
        indicators.append(
            {
                "name": "HTTPS Not Present",
                "points": 20,
                "matched": [detail],
                "explanation": (
                    "The URL does not explicitly use HTTPS encryption. Without HTTPS, traffic "
                    "is not encrypted and fake sites often skip valid SSL/TLS certificates."
                ),
            }
        )

    # 2. Check whether the host is a raw IP address
    host_is_ip = is_ip_address(hostname)
    if host_is_ip:
        indicators.append(
            {
                "name": "IP Address Used Instead of Domain Name",
                "points": 30,
                "matched": [hostname],
                "explanation": (
                    "The URL points directly to a numeric IP address instead of a standard domain name. "
                    "Legitimate services rarely ask users to log in via raw IP addresses."
                ),
            }
        )

    # 3. Check whether the URL uses a predefined URL-shortening domain
    clean_host = hostname[4:] if hostname.startswith("www.") else hostname
    if clean_host in SHORTENER_DOMAINS:
        indicators.append(
            {
                "name": "URL-Shortening Service Detected",
                "points": 20,
                "matched": [clean_host],
                "explanation": (
                    "The domain belongs to a URL shortener. Shortened links hide the real "
                    "destination domain until opened."
                ),
            }
        )

    # 4. Check for unusually many subdomains (ignore IP addresses)
    if not host_is_ip and clean_host:
        domain_parts = [part for part in clean_host.split(".") if part]
        if len(domain_parts) >= 4:
            indicators.append(
                {
                    "name": "Unusually Many Subdomains",
                    "points": 15,
                    "matched": [f"{len(domain_parts)} domain levels ({clean_host})"],
                    "explanation": (
                        "The web address contains many subdomain levels. Attackers sometimes place "
                        "trusted brand names in subdomains to disguise the actual root domain."
                    ),
                }
            )

    # 5. Check for suspicious structural patterns in the URL
    pattern_findings = []
    if "@" in raw_url:
        pattern_findings.append("Contains '@' symbol (can hide real destination)")
    if hostname.count("-") >= 3:
        pattern_findings.append(f"Excessive hyphens in domain ({hostname.count('-')} hyphens)")
    if len(raw_url) > 100:
        pattern_findings.append(f"Unusually long URL ({len(raw_url)} characters)")
    if "//" in parsed.path:
        pattern_findings.append("Contains '//' inside URL path")
    if "xn--" in hostname or any(ord(ch) > 127 for ch in raw_url):
        pattern_findings.append("Contains punycode ('xn--') or non-ASCII characters")

    if pattern_findings:
        indicators.append(
            {
                "name": "Suspicious URL Patterns",
                "points": 20,
                "matched": pattern_findings,
                "explanation": (
                    "The URL contains structural patterns—such as '@', excessive hyphens, punycode, "
                    "or abnormal length—that are often used to mask deceptive web addresses."
                ),
            }
        )

    # 6. Check for suspicious keywords inside the URL
    matched_words = []
    for word in SUSPICIOUS_URL_WORDS:
        if re.search(r"(?:^|[^a-z0-9])" + re.escape(word) + r"(?:$|[^a-z0-9])", url_lower):
            matched_words.append(word)

    if matched_words:
        indicators.append(
            {
                "name": "Suspicious Words in URL",
                "points": 15,
                "matched": matched_words,
                "explanation": (
                    "The URL contains sensitive words (such as login, verify, bank, or reward). "
                    "While legitimate sites may use some of these words, phishing links frequently "
                    "combine them with unfamiliar domains."
                ),
            }
        )

    risk_score = calculate_risk_score(indicators)
    risk_level = get_risk_level(risk_score)

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "indicators": indicators,
    }


def get_safety_recommendations(analysis_type, risk_level):
    """Return clear, beginner-friendly safety recommendations based on type and risk."""
    recommendations = []

    if risk_level == "High Risk":
        recommendations.append(
            "Do not reply, send money, or enter any passwords, OTPs, or banking details."
        )
        recommendations.append(
            "Verify the claim independently by contacting the organization via its official website or customer care number."
        )
    elif risk_level == "Medium Risk":
        recommendations.append(
            "Pause and verify the sender or website before taking any action."
        )
        recommendations.append(
            "Avoid clicking links directly; instead, open a browser and type the official website address yourself."
        )
    else:
        recommendations.append(
            "Even when few or no rule indicators match, stay cautious with unexpected messages or unfamiliar links."
        )

    if analysis_type == "URL":
        recommendations.append(
            "Inspect the root domain carefully (just before '.com', '.in', '.org', etc.) for spelling tricks."
        )
        recommendations.append(
            "Prefer websites that use valid HTTPS and avoid entering credentials on shortened or IP-based links."
        )
    else:
        recommendations.append(
            "Never share OTPs, PINs, or passwords with anyone over SMS, email, or phone."
        )
        recommendations.append(
            "Report confirmed phishing or spam messages to your email provider, mobile carrier, or local cybercrime portal."
        )

    return recommendations


@app.route("/", methods=["GET"])
def index():
    """Render the ScamShield Home Dashboard."""
    stats = database.get_analysis_stats()
    recent_analyses = database.get_recent_analyses(limit=5)
    return render_template(
        "index.html",
        active_page="dashboard",
        stats=stats,
        recent_analyses=recent_analyses,
        message_error=None,
        url_error=None,
        message_input="",
        url_input="",
    )


@app.route("/analyze/message", methods=["GET", "POST"])
def analyze_message_route():
    """Analyze submitted SMS/email text using predefined Python rules."""
    if request.method == "GET":
        return redirect(url_for("index"))

    message_text = request.form.get("message_text", "").strip()
    if not message_text:
        stats = database.get_analysis_stats()
        recent_analyses = database.get_recent_analyses(limit=5)
        return (
            render_template(
                "index.html",
                active_page="dashboard",
                stats=stats,
                recent_analyses=recent_analyses,
                message_error="Please paste a message or email text before clicking Analyze.",
                url_error=None,
                message_input="",
                url_input="",
            ),
            400,
        )

    analysis = analyze_message(message_text)
    analysis_id = database.save_analysis(
        analysis_type="Message",
        content=message_text,
        risk_score=analysis["risk_score"],
        risk_level=analysis["risk_level"],
        indicators=analysis["indicators"],
    )
    record = database.get_analysis_by_id(analysis_id)
    recommendations = get_safety_recommendations("Message", record["risk_level"])

    return render_template(
        "result.html",
        active_page="dashboard",
        record=record,
        recommendations=recommendations,
    )


@app.route("/analyze/url", methods=["GET", "POST"])
def analyze_url_route():
    """Analyze a submitted URL locally without visiting or fetching it."""
    if request.method == "GET":
        return redirect(url_for("index"))

    raw_url = request.form.get("url_text", "").strip()
    is_valid, error_message = validate_url_input(raw_url)

    if not is_valid:
        stats = database.get_analysis_stats()
        recent_analyses = database.get_recent_analyses(limit=5)
        return (
            render_template(
                "index.html",
                active_page="dashboard",
                stats=stats,
                recent_analyses=recent_analyses,
                message_error=None,
                url_error=error_message,
                message_input="",
                url_input=raw_url,
            ),
            400,
        )

    analysis = analyze_url(raw_url)
    analysis_id = database.save_analysis(
        analysis_type="URL",
        content=raw_url,
        risk_score=analysis["risk_score"],
        risk_level=analysis["risk_level"],
        indicators=analysis["indicators"],
    )
    record = database.get_analysis_by_id(analysis_id)
    recommendations = get_safety_recommendations("URL", record["risk_level"])

    return render_template(
        "result.html",
        active_page="dashboard",
        record=record,
        recommendations=recommendations,
    )


@app.route("/history", methods=["GET"])
def history():
    """Display all previously saved message and URL analyses."""
    analyses = database.get_all_analyses()
    stats = database.get_analysis_stats()
    status_message = request.args.get("status", "")
    return render_template(
        "history.html",
        active_page="history",
        analyses=analyses,
        stats=stats,
        status_message=status_message,
    )


@app.route("/history/<int:analysis_id>", methods=["GET"])
def view_analysis(analysis_id):
    """Display full details for a previously saved analysis."""
    record = database.get_analysis_by_id(analysis_id)
    if record is None:
        return (
            render_template(
                "history.html",
                active_page="history",
                analyses=database.get_all_analyses(),
                stats=database.get_analysis_stats(),
                status_message="not_found",
            ),
            404,
        )

    recommendations = get_safety_recommendations(record["analysis_type"], record["risk_level"])
    return render_template(
        "result.html",
        active_page="history",
        record=record,
        recommendations=recommendations,
    )


@app.route("/history/delete/<int:analysis_id>", methods=["POST"])
def delete_single_analysis(analysis_id):
    """Delete an individual analysis record and return to the history page."""
    deleted = database.delete_analysis(analysis_id)
    status = "deleted" if deleted else "not_found"
    return redirect(url_for("history", status=status))


@app.route("/history/confirm-clear", methods=["GET"])
def confirm_clear_history():
    """Show a plain HTML confirmation page before clearing all history."""
    stats = database.get_analysis_stats()
    if stats["total"] == 0:
        return redirect(url_for("history"))
    return render_template(
        "confirm_clear.html",
        active_page="history",
        total_count=stats["total"],
    )


@app.route("/history/clear", methods=["POST"])
def clear_history():
    """Clear all saved analyses after HTML form confirmation."""
    database.clear_all_analyses()
    return redirect(url_for("history", status="cleared"))


@app.route("/safety-guide", methods=["GET"])
def safety_guide():
    """Display the Cybersecurity Safety Guide page."""
    return render_template("safety_guide.html", active_page="safety_guide")


@app.errorhandler(404)
def page_not_found(error):
    """Handle unknown routes gracefully."""
    return redirect(url_for("index"))


if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5001)

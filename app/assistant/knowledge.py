"""
VeriLink AI: the assistant's trusted safety notes and how the right ones are found.

Retrieval-augmented generation (RAG), kept small and offline:
- About 30 short notes written for this project (no outside documents, no web search).
- TF-IDF (word-importance scores) finds the 3 notes that best match the question.
- Those notes are given to the model as "trusted notes", so answers stay grounded and
  consistent instead of relying only on what the model remembers (OWASP LLM09 Misinformation).
"""

from __future__ import annotations

from functools import lru_cache

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

NOTES: list[tuple[str, str]] = [
    ("What phishing is",
     "Phishing is a trick where criminals pretend to be a trusted company or person, such as a bank, courier, "
     "school or friend, to make you click a link, open a file or share passwords, one-time codes or card details. "
     "It arrives by email, SMS, WhatsApp, social media, phone calls and fake adverts."),
    ("How to read a link's real domain",
     "The real owner of a link is the part just before the first single slash, read from the right: in "
     "https://paypal.com.secure-check.xyz/login the real domain is secure-check.xyz, not paypal.com. "
     "Brand names placed at the start, in subdomains or in the path do not make a link official."),
    ("The padlock and HTTPS",
     "HTTPS and the padlock only mean the connection is encrypted. They do not prove the site is honest: "
     "most phishing sites today also use HTTPS. A missing padlock on a login or payment page is a strong warning sign."),
    ("Shortened links",
     "Short links such as bit.ly hide the real destination. Criminals use them to hide fake domains. "
     "Treat a short link from an unexpected message with care and check where it really leads before entering anything."),
    ("IP addresses instead of names",
     "Real companies use website names, not raw numbers like 192.168.10.5 or 203.0.113.9. "
     "A login or payment link that uses an IP address is a classic phishing sign."),
    ("Look-alike letters",
     "Criminals register domains that look like real ones: rn instead of m, 0 instead of o, extra hyphens, "
     "or international letters that look identical (shown as xn-- in the address). Read the domain slowly."),
    ("Urgent or too-good-to-be-true messages",
     "Pressure is the main tool of scams: your account will be blocked today, you won a prize, a parcel is held, "
     "pay a small fee now. Real organisations give you time and never ask for passwords or codes by message."),
    ("One-time codes (OTP) and passwords",
     "Never share a one-time code, PIN or password with anyone, including people claiming to be bank staff, "
     "courier companies or support agents. A code sent to you is only for you to type yourself on the official site or app."),
    ("What to do after clicking a bad link",
     "If you only opened the page, close it, clear the tab and run your device's security scan. If you typed a password, "
     "change it straight away on the official site and turn on two-factor authentication. If you entered card or bank "
     "details, call your bank on the number printed on your card and ask them to block the card."),
    ("Checking a message that claims to be from your bank",
     "Do not use links or phone numbers inside the message. Open the bank's official app, or call the number on the back "
     "of your card, and ask if the message is real. Banks never ask for full passwords, PINs or one-time codes."),
    ("Two-factor authentication (2FA)",
     "Two-factor authentication adds a second step, usually a 6-digit code from an authenticator app, so a stolen password "
     "alone cannot open your account. Authenticator apps are safer than SMS codes. Keep recovery codes somewhere safe."),
    ("Strong passwords",
     "Use a long passphrase of several random words, a different one for every important account, kept in a password "
     "manager. Length matters more than symbols. Never reuse your email password anywhere else."),
    ("Fake online shops and job offers",
     "Fake shops use very low prices, new domains, no real contact details and ask for bank transfers only. "
     "Fake job offers ask for a registration fee, ID copies or bank details early. Search the company name with the word scam."),
    ("QR code phishing",
     "A QR code is just a hidden link. Scan codes only from sources you trust, and check the address your phone shows "
     "before opening it, especially on posters, parking meters and unexpected emails."),
    ("How VeriLink AI scores a link",
     "VeriLink AI reads only the text of the link and never opens the site. A machine-learning model gives a risk score from "
     "0 to 100, and clear warning signs can raise it: below 20 is Safe, 20 to 78 is Suspicious, 79 and above is Fake. "
     "Admins also keep lists of known safe and known fake sites."),
    ("Limits of any link checker",
     "No checker is perfect. A brand-new fake site can look normal, and some unusual but honest links can look suspicious. "
     "A Safe result is a good sign, not a guarantee: still check the address before typing passwords. "
     "If you think a result is wrong, use Report it on the result page."),
    ("SMS and WhatsApp scams",
     "Scam texts claim a parcel fee is due, a prize is waiting, or your bank account or SIM will be blocked, and include a link. "
     "Do not reply or click. Check the claim in the company's official app, or by calling the number on its official website."),
    ("Checking who really sent an email",
     "The sender's display name can be anything. Look at the full address after the @ sign for misspellings or extra words, and "
     "check whether replies would go to a different address. When unsure, contact the organisation through its official app."),
    ("Unexpected email attachments",
     "Do not open unexpected invoices, ZIP files, programs, or documents that ask you to enable macros or editing. HTML "
     "attachments that open a sign-in page are a common trick. Ask the sender through another channel first."),
    ("Fake customer support numbers",
     "Criminals post fake helpline numbers in search adverts and social media comments. Only use contact details from the "
     "company's official website or app. Real support staff never ask for your password, PIN or one-time codes."),
    ("Remote access and tech support scams",
     "Pop-ups saying your device is infected and telling you to call a number are fake. Close the browser. Never install remote "
     "access apps such as AnyDesk or TeamViewer because a stranger asked you to."),
    ("Hacked friends' accounts",
     "A message from a friend asking for money, a code sent to your phone, or a vote on a link may come from their hacked "
     "account. Call them on a known number to check. Never forward a code sent to you."),
    ("Investment and crypto scams",
     "Promises of guaranteed or very high returns, pressure to invest quickly, celebrity endorsements and trading apps you were "
     "sent a link to are warning signs. Never send money to someone you only know online."),
    ("Public Wi-Fi",
     "Open Wi-Fi in cafes and airports can be watched or faked. Avoid banking and important sign-ins on it; use mobile data "
     "instead. Turn off automatic joining of open networks."),
    ("Keeping devices updated",
     "Updates close security holes that attackers use. Turn on automatic updates for your phone, computer and browser, and "
     "install apps only from the official app store."),
    ("Browser warnings",
     "If your browser says a site is deceptive, dangerous or does not support a secure connection, go back. Do not click "
     "continue, especially before typing a password or card details."),
    ("SIM swap and losing your phone number",
     "If your phone suddenly loses all signal and you get unexpected code messages, criminals may have moved your number to "
     "their SIM. Contact your mobile operator at once. Authenticator apps are safer than SMS codes."),
    ("Unexpected password reset emails",
     "A password reset email you did not ask for can mean someone typed your email. Do not click it; your password stays the "
     "same. If it keeps happening, change your password and turn on two-factor authentication."),
    ("Using VeriLink AI",
     "Paste a link on the home page or dashboard to check it. Guests can check 5 links an hour; signed-in users 60 an hour, "
     "with a saved history they can search, export and delete. Open a result to explain it or report a wrong result."),
    ("Your privacy and data on VeriLink AI",
     "Your data is used only to run VeriLink AI and is never sold. VeriLink AI never opens the links you check. Guest checks are not saved. Your saved checks are visible only to you and "
     "you can delete them or your whole account. Assistant messages are not stored; emails and long numbers are removed "
     "before they are sent to the AI service."),
    ("Reporting phishing",
     "Use the Report phishing or Report spam button in your email or messaging app, tell the real company through its "
     "official website, and if you lost money, contact your bank first and then your local cybercrime authority."),
]


@lru_cache(maxsize=1)
def _index():
    vectorizer = TfidfVectorizer(stop_words="english", ngram_range=(1, 2), sublinear_tf=True)
    matrix = vectorizer.fit_transform([f"{title}. {text}" for title, text in NOTES])
    return vectorizer, matrix


def find_notes(question: str, limit: int = 3, minimum: float = 0.05) -> list[tuple[str, str]]:
    vectorizer, matrix = _index()
    scores = cosine_similarity(vectorizer.transform([question]), matrix)[0]
    ranked = sorted(range(len(NOTES)), key=lambda i: scores[i], reverse=True)
    return [NOTES[i] for i in ranked[:limit] if scores[i] >= minimum]

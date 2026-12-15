"""Brand mimicry checks for display names, domains and links."""
from __future__ import annotations

import re

from .domains import registrable_domain

# Brands that appear in forged display names, lookalike domains and shared
# document lures. Each entry lists the domains the brand uses for mail and its
# document or invite links.
BRANDS = {
    "slack": ("Slack", ("slack.com", "slackhq.com")),
    "microsoft 365": ("Microsoft 365", ("microsoft.com", "office.com", "office365.com", "microsoftonline.com", "sharepoint.com", "onedrive.live.com", "live.com", "outlook.com")),
    "microsoft": ("Microsoft", ("microsoft.com", "office.com", "office365.com", "microsoftonline.com", "sharepoint.com", "onedrive.live.com", "live.com", "outlook.com")),
    "office 365": ("Office 365", ("microsoft.com", "office.com", "office365.com", "microsoftonline.com", "sharepoint.com", "onedrive.live.com", "live.com", "outlook.com")),
    "sharepoint": ("SharePoint", ("sharepoint.com", "microsoft.com")),
    "onedrive": ("OneDrive", ("onedrive.live.com", "sharepoint.com", "microsoft.com", "live.com")),
    "outlook": ("Outlook", ("outlook.com", "microsoft.com", "office.com", "live.com")),
    "google docs": ("Google Docs", ("docs.google.com", "google.com")),
    "google drive": ("Google Drive", ("drive.google.com", "google.com")),
    "google workspace": ("Google Workspace", ("google.com", "workspace.google.com")),
    "gmail": ("Gmail", ("gmail.com", "google.com", "googlemail.com")),
    "google": ("Google", ("google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "youtube.com", "youtu.be", "google-analytics.com")),
    "evernote": ("Evernote", ("evernote.com",)),
    "docusign": ("DocuSign", ("docusign.com", "docusign.net")),
    "dropbox": ("Dropbox", ("dropbox.com",)),
    "notion": ("Notion", ("notion.so", "notion.site")),
    "canva": ("Canva", ("canva.com",)),
    "figma": ("Figma", ("figma.com",)),
    "zoom": ("Zoom", ("zoom.us", "zoom.com")),
    "adobe sign": ("Adobe Sign", ("adobesign.com", "adobe.com")),
    "adobe": ("Adobe", ("adobe.com", "adobesign.com")),
    "paypal": ("PayPal", ("paypal.com", "paypalobjects.com")),
    "amazon": ("Amazon", ("amazon.com", "amazon.co.uk", "amazon.de", "amazon.in", "amazon.ca", "amazon.com.au", "amazonaws.com")),
    "apple": ("Apple", ("apple.com", "icloud.com")),
    "icloud": ("iCloud", ("icloud.com", "apple.com")),
    "linkedin": ("LinkedIn", ("linkedin.com",)),
    "netflix": ("Netflix", ("netflix.com",)),
    "dhl": ("DHL", ("dhl.com", "dhl.de", "dhlparcel.com")),
    "fedex": ("FedEx", ("fedex.com",)),
    "usps": ("USPS", ("usps.com",)),
    "correios": ("Correios", ("correios.com.br",)),
    "facebook": ("Facebook", ("facebook.com", "fb.com", "meta.com")),
    "instagram": ("Instagram", ("instagram.com", "facebook.com")),
    "whatsapp": ("WhatsApp", ("whatsapp.com", "wa.me")),
    "stripe": ("Stripe", ("stripe.com",)),
    "github": ("GitHub", ("github.com", "githubusercontent.com")),
}

# Extra domains used by legitimate brands that look close to invite or delivery mail.
_BRAND_EXTRA_DOMAINS = {
    "ups": ("UPS", ("ups.com", "ups.com.ng")),
}

_RISKY_TLDS = {
    "buzz", "click", "sbs", "cfd", "icu", "rest", "monster", "quest", "bar", "bond",
    "cyou", "lol", "top", "xyz", "cc", "ws", "pw", "tk", "ml", "ga", "cf", "gq",
    "shop", "pro", "live", "online", "site", "website", "store", "info", "biz",
}

# Words scammers add to a brand name to make a fake domain look official.
_LURE_WORDS = (
    "secure", "security", "verify", "verification", "login", "signin", "update", "alert",
    "support", "helpdesk", "billing", "invoice", "payment", "pay", "account", "portal",
    "official", "notify", "notification", "service", "office", "mail", "team", "hr",
    "finance", "dispatch", "tracking", "delivery", "confirm", "invite", "invitation",
    "docs", "document", "documents", "share", "files", "cloud", "auth", "sso", "help",
    "recovery", "restore", "unlock", "suspend", "suspended", "refund", "reward", "gift",
)

_INVITE_SERVICES = (
    ("Slack", ("slack.com",)),
    ("Google Docs", ("docs.google.com", "drive.google.com", "google.com")),
    ("Microsoft SharePoint", ("sharepoint.com", "microsoft.com")),
    ("Microsoft OneDrive", ("onedrive.live.com", "sharepoint.com", "microsoft.com")),
    ("Microsoft Teams", ("teams.microsoft.com", "microsoft.com")),
    ("Dropbox", ("dropbox.com",)),
    ("Notion", ("notion.so", "notion.site")),
    ("Canva", ("canva.com",)),
    ("Figma", ("figma.com",)),
    ("DocuSign", ("docusign.com", "docusign.net")),
    ("Evernote", ("evernote.com",)),
)

_DOC_PLATFORMS = (
    ("Evernote", ("evernote.com",)),
    ("Notion", ("notion.so", "notion.site")),
    ("Google Drive", ("drive.google.com", "docs.google.com")),
    ("Dropbox", ("dropbox.com",)),
    ("Box", ("box.com",)),
    ("OneDrive", ("onedrive.live.com", "sharepoint.com")),
    ("Canva", ("canva.com",)),
    ("Figma", ("figma.com",)),
    ("DocuSign", ("docusign.com", "docusign.net")),
)

INVITE_PHRASES = (
    "invited you", "you have been invited", "accept invitation", "accept the invitation",
    "join the workspace", "join my workspace", "shared a document", "shared a file with you",
    "shared a file with you", "sent you a document", "sent you a file", "review the document",
    "open the document", "view the document", "edit a document", "sign the document",
    "sign this document", "e-sign", "esign", "click to view document", "new document",
    "document is ready", "file is ready for review", "sharepoint document", "google doc",
)

LINK_ACTION_WORDS = (
    "accept invitation", "accept the invitation", "open document", "view document", "sign document",
    "accept", "download", "verify", "confirm", "login", "log in", "sign in", "reset", "unlock",
    "click here", "claim", "track", "pay now", "activate", "authenticate", "restore", "reactivate",
)


def _clean_domain(domain: str) -> str:
    return (domain or "").lower().strip(".")


def domain_matches(domain: str, allowed: tuple[str, ...]) -> bool:
    d = _clean_domain(domain)
    if not d:
        return False
    for suffix in allowed:
        s = suffix.lower().strip(".")
        if d == s or d.endswith("." + s):
            return True
    return False


def brands_in_text(text: str) -> list[tuple[str, tuple[str, ...]]]:
    """Find brand names in text, longest name first."""
    low = (text or "").lower()
    hits: list[tuple[str, tuple[str, ...]]] = []
    for key in sorted(list(BRANDS) + list(_BRAND_EXTRA_DOMAINS), key=len, reverse=True):
        label, allowed = BRANDS.get(key) or _BRAND_EXTRA_DOMAINS[key]
        if key == "ups":
            if not re.search(r"(?<![A-Za-z])UPS(?![A-Za-z])", text or ""):
                continue
        elif not re.search(r"(?<![a-z])" + re.escape(key) + r"(?![a-z])", low):
            continue
        if any(label == h[0] for h in hits):
            continue
        # Skip shorter brand names already covered by a longer hit.
        if key in ("microsoft", "google", "adobe", "apple") and any(h[0].lower().startswith(key) and h[0] != label for h in hits):
            continue
        hits.append((label, allowed))
    return hits


def brand_claim_mismatch(from_name: str, from_domain: str) -> tuple[str, tuple[str, ...]] | None:
    for label, allowed in brands_in_text(from_name):
        if not domain_matches(from_domain, allowed):
            return label, allowed
    return None


def brand_domain_imitation(domain: str) -> tuple[str, tuple[str, ...], str] | None:
    """Return (brand, allowed, reason) when a domain copies a brand name."""
    d = _clean_domain(domain)
    if not d:
        return None
    reg = registrable_domain(d)
    if not reg:
        return None
    label = reg.split(".")[0]
    flat = label.replace("-", "")
    tld = reg.rsplit(".", 1)[-1] if "." in reg else ""
    for key in sorted(list(BRANDS) + list(_BRAND_EXTRA_DOMAINS), key=len, reverse=True):
        brand, allowed = BRANDS.get(key) or _BRAND_EXTRA_DOMAINS[key]
        if domain_matches(d, allowed):
            return None
        token = key.replace(" ", "")
        if token not in flat:
            continue
        # "amazon" must not fire on a normal word like "amazonian" unless near a lure.
        if token == "ups":
            continue
        extra = flat.replace(token, "", 1)
        if not extra:
            return brand, allowed, "uses the name %s on .%s" % (brand, tld)
        has_hyphen = "-" in label
        lure = next((w for w in _LURE_WORDS if w in flat.replace(token, "")), "")
        if lure or (has_hyphen and len(flat) <= len(token) + 18):
            reason = "uses the name %s with an extra word" % brand
            if lure:
                reason += " ('%s')" % lure
            if tld in _RISKY_TLDS:
                reason += " on .%s" % tld
            return brand, allowed, reason
    return None


def link_brand_mismatch(text: str, domain: str) -> tuple[str, tuple[str, ...]] | None:
    for label, allowed in brands_in_text(text or ""):
        if not domain_matches(domain, allowed):
            return label, allowed
    return None


def _msg_text(subject: str, body: str) -> str:
    return ((subject or "") + "\n" + (body or "")).lower()


def invite_service(sender_name: str = "", sender_domain: str = "", subject: str = "", body: str = "") -> tuple[str, tuple[str, ...]] | None:
    """Detect the collaboration service an invite claims to come from."""
    name = (sender_name or "").lower()
    text = _msg_text(subject, body)
    invite_ctx = is_invite_context(subject, body)
    for label, allowed in _INVITE_SERVICES:
        if domain_matches(sender_domain, allowed):
            # A real service address only counts as an invite when the text is an invite.
            if invite_ctx:
                return label, allowed
        if re.search(r"(?<![a-z])" + re.escape(label.lower()) + r"(?![a-z])", name):
            return label, allowed
        if invite_ctx and re.search(r"(?<![a-z])" + re.escape(label.lower()) + r"(?![a-z])", text):
            return label, allowed
    # Short names that are easy to write in a subject.
    if re.search(r"(?<![a-z])slack(?![a-z])", name):
        return "Slack", ("slack.com", "slackhq.com")
    if invite_ctx and re.search(r"(?<![a-z])slack(?![a-z])", text):
        return "Slack", ("slack.com", "slackhq.com")
    if re.search(r"(?<![a-z])google docs?(?![a-z])", name):
        return "Google Docs", ("docs.google.com", "drive.google.com", "google.com")
    if invite_ctx and re.search(r"(?<![a-z])google docs?(?![a-z])", text):
        return "Google Docs", ("docs.google.com", "drive.google.com", "google.com")
    if re.search(r"(?<![a-z])sharepoint(?![a-z])", name):
        return "Microsoft SharePoint", ("sharepoint.com", "microsoft.com")
    if invite_ctx and re.search(r"(?<![a-z])sharepoint(?![a-z])", text):
        return "Microsoft SharePoint", ("sharepoint.com", "microsoft.com")
    if re.search(r"(?<![a-z])onedrive(?![a-z])", name):
        return "Microsoft OneDrive", ("onedrive.live.com", "sharepoint.com", "microsoft.com")
    if invite_ctx and re.search(r"(?<![a-z])onedrive(?![a-z])", text):
        return "Microsoft OneDrive", ("onedrive.live.com", "sharepoint.com", "microsoft.com")
    if re.search(r"(?<![a-z])(microsoft )?teams(?![a-z])", name):
        return "Microsoft Teams", ("teams.microsoft.com", "microsoft.com")
    if invite_ctx and re.search(r"(?<![a-z])(microsoft )?teams(?![a-z])", text):
        return "Microsoft Teams", ("teams.microsoft.com", "microsoft.com")
    return None


def doc_platform(domain: str) -> str:
    for label, allowed in _DOC_PLATFORMS:
        if domain_matches(domain, allowed):
            return label
    return ""


def is_invite_context(subject: str, body: str) -> bool:
    text = _msg_text(subject, body)
    return any(p in text for p in INVITE_PHRASES)


def risky_inviter(inviter: str, service_domain: str = "") -> str:
    """Return a reason when the inviter address looks fake, else empty."""
    addr = (inviter or "").strip().lower()
    if "@" not in addr:
        return ""
    dom = addr.rsplit("@", 1)[-1]
    local = addr.split("@", 1)[0]
    if service_domain and domain_matches(dom, (service_domain,)):
        return ""
    tld = dom.rsplit(".", 1)[-1] if "." in dom else ""
    digits = len(re.findall(r"\d", local))
    risky_tld = tld in _RISKY_TLDS
    odd_handle = digits >= 5 or (len(local) >= 8 and digits >= 3)
    if not (risky_tld or odd_handle):
        return ""
    bits = []
    if risky_tld:
        bits.append("uses .%s, a cheap domain often used for bulk invites" % tld)
    if odd_handle:
        bits.append("has %d digits in the name" % digits)
    return "; ".join(bits)


def inviter_address(body: str) -> str:
    m = re.search(r"(?i)\b(?:invited by|shared by|sent by)\s+([^\n]{1,200})", body or "")
    if not m:
        return ""
    em = re.search(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", m.group(1))
    return em.group(0).strip(".,;:)").lower() if em else ""


def random_workspace(links: list[dict]) -> str:
    for l in links:
        dom = _clean_domain(l.get("domain") or "")
        if dom.endswith(".slack.com"):
            sub = dom[:-len(".slack.com")]
            if re.match(r"^(?:workspace|team|ws)[0-9a-z]{3,}-[0-9a-f]{5,}$", sub) or re.match(r"^[a-z]+[0-9a-f]{4,}-[0-9a-f]{6,}$", sub):
                if re.search(r"\d", sub):
                    return dom
    return ""


def link_action(text: str) -> str:
    low = (text or "").lower()
    for w in LINK_ACTION_WORDS:
        if w in low:
            return w
    return ""

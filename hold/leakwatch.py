"""Leak Watch: look for company terms in public code repositories."""
from __future__ import annotations

from .team import TeamError

GITHUB_SEARCH = "https://api.github.com/search/code"


def github_search(term: str, token: str, http=None) -> list[dict]:
    """Search public GitHub code for one term. Needs a GitHub token."""
    import httpx
    http = http or httpx
    headers = {"Authorization": "Bearer " + token, "Accept": "application/vnd.github.text-match+json",
               "User-Agent": "Hold-LeakWatch"}
    try:
        r = http.get(GITHUB_SEARCH, headers=headers, params={"q": '"%s"' % term, "per_page": "20"}, timeout=20.0)
    except Exception as exc:
        raise TeamError("Could not reach GitHub. Check the internet connection and try again.") from exc
    if r.status_code in (401, 403):
        raise TeamError("GitHub refused the code search. Check the token and its rate limit, or add a token with public code read access.")
    if r.status_code == 422:
        return []
    if r.status_code != 200:
        raise TeamError("GitHub code search failed (error %s)." % r.status_code)
    try:
        items = r.json().get("items") or []
    except Exception:
        items = []
    out = []
    for it in items:
        repo = str(((it.get("repository") or {}).get("full_name")) or "").strip()
        path = str(it.get("path") or "").strip()
        url = str(it.get("html_url") or "").strip()
        excerpt = ""
        for m in it.get("text_matches") or []:
            frag = str(m.get("fragment") or "").strip()
            if frag:
                excerpt = frag[:300]
                break
        if repo:
            out.append({"term": term, "repo": repo, "path": path, "url": url, "excerpt": excerpt})
    return out


def terms_for(team, org_id: str, hold=None) -> list[str]:
    """Terms to watch: the saved list plus the company email domain and supplier details."""
    settings = team.desk_settings(org_id)
    terms = [t.strip().lower() for t in (settings.get("leak_terms") or "").split(",") if t.strip()]
    org = team.get_org(org_id) or {}
    email = (org.get("email") or "").lower()
    if "@" in email:
        domain = email.split("@", 1)[1]
        if domain and domain not in ("gmail.com", "yahoo.com", "outlook.com", "hotmail.com"):
            terms.append(domain)
    if hold is not None:
        try:
            for s in hold.suppliers(org_id):
                if s.get("domain"):
                    terms.append(str(s["domain"]).lower())
                if s.get("email"):
                    terms.append(str(s["email"]).lower())
        except Exception:
            pass
    return list(dict.fromkeys([t for t in terms if t]))[:12]


def run_leak_scan(team, org_id: str, hold=None, searcher=None, terms: list[str] | None = None) -> dict:
    settings = team.desk_settings(org_id)
    token = settings.get("github_token") or ""
    use = terms if terms is not None else terms_for(team, org_id, hold)
    if not use:
        raise TeamError("Add company terms or a domain in security desk settings first.")
    if searcher is None:
        if not token:
            raise TeamError("Leak Watch needs a GitHub token with public code search. Add a read-only token in security desk settings.")
        searcher = lambda term: github_search(term, token)
    hits: list[dict] = []
    errors = 0
    for term in use[:12]:
        try:
            found = searcher(term) or []
        except TeamError:
            raise
        except Exception:
            errors += 1
            continue
        for h in found:
            h = dict(h)
            h.setdefault("term", term)
            hits.append(h)
    new = team.leaks_upsert(org_id, hits)
    return {"terms": len(use[:12]), "hits": len(hits), "new": len(new), "errors": errors}

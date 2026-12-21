"""Run response actions on company mail and identity accounts with Hold Cloud."""
from __future__ import annotations

from .team import TeamError, CLOUD_ACTIONS, APPROVAL_ACTIONS

ACTION_TEXT = {
    "quarantine_mail": "Move one message out of the inbox to Spam or Junk. The message stays in the mailbox and can be moved back.",
    "block_sender": "Block a sender for the whole company. Microsoft 365 needs an Exchange admin for this. Google Workspace uses a Gmail filter.",
    "disable_account": "Stop a mail account from signing in. Reversible only by an admin.",
    "revoke_sessions": "Sign the user out of all active sessions.",
    "block_ip": "Block an IP address on the server firewall.",
    "kill_process": "Stop one process on a server.",
    "disable_user": "Disable one local user on a server.",
    "isolate_host": "Cut a server off the network with local firewall rules.",
}


def _provider_watch(team, org_id: str, provider: str = ""):
    rows = [w for w in team.active_watches() if w.get("kind") in ("microsoft", "workspace")]
    if provider:
        rows = [w for w in rows if w.get("kind") == provider]
    return rows[0] if rows else None


def _client(provider: str, cfg: dict, factory=None):
    if factory is not None:
        if isinstance(factory, dict):
            fn = factory.get(provider)
            return fn(cfg) if fn else None
        if callable(factory):
            return factory(provider, cfg)
    from .mailcloud import client_for
    return client_for(provider, cfg)


def execute_action(team, org_id: str, action_row: dict, client_factory=None) -> dict:
    """Run one cloud action (or record a dry run) and save the result on the action."""
    action = action_row.get("action")
    if action not in CLOUD_ACTIONS:
        raise TeamError("This action runs on Hold Edge, not Hold Cloud.")
    aid = int(action_row["id"])
    try:
        params = action_row.get("params_data")
    except Exception:
        params = None
    if params is None:
        import json
        try:
            params = json.loads(action_row.get("params") or "{}")
        except Exception:
            params = {}
    settings = team.desk_settings(org_id)
    dry_run = bool(settings.get("dry_run", True))
    target = (action_row.get("target") or "").strip()
    provider = (params.get("provider") or "").strip().lower()
    watch = _provider_watch(team, org_id, provider)
    if not watch:
        res = "No Microsoft 365 or Google Workspace watch is connected. Add the mailbox watch first."
        return team.action_finish(org_id, aid, False, res)
    provider = watch["kind"]
    cfg = watch.get("config_data") or {}
    label = {"microsoft": "Microsoft 365", "workspace": "Google Workspace"}[provider]
    plan = ""
    if action == "quarantine_mail":
        mid = (params.get("message_id") or (target if "@" not in target else "") or "").strip()
        mailbox = (params.get("mailbox") or (target if "@" in target else "") or cfg.get("mailbox") or "").strip()
        if not mid:
            return team.action_finish(org_id, aid, False, "Type the message ID to quarantine.")
        plan = "Move message %s in %s to the spam folder." % (mid[:60], mailbox or "the mailbox")
        if dry_run:
            return team.action_finish(org_id, aid, True, "Dry run: " + plan)
        try:
            client = _client(provider, cfg, client_factory)
            if client is None:
                return team.action_finish(org_id, aid, False, "No client for %s." % provider)
            if provider == "microsoft":
                out = client.move_message(mid, folder="junkemail", mailbox=mailbox or cfg.get("mailbox"))
            else:
                out = client.quarantine_message(mid, mailbox=mailbox or cfg.get("mailbox"))
            return team.action_finish(org_id, aid, True, ("%s. %s" % (plan, out or "Done"))[:900])
        except TeamError as exc:
            return team.action_finish(org_id, aid, False, str(exc) + " The action was not done.")
        except Exception as exc:
            return team.action_finish(org_id, aid, False, "Provider error: %s" % str(exc)[:300])
    if action == "block_sender":
        sender = (target or params.get("sender") or "").strip()
        if "@" not in sender:
            return team.action_finish(org_id, aid, False, "Type the sender email address.")
        plan = "Block %s for the %s company." % (sender, label)
        if dry_run:
            return team.action_finish(org_id, aid, True, "Dry run: " + plan)
        try:
            client = _client(provider, cfg, client_factory)
            out = client.block_sender(sender)
            return team.action_finish(org_id, aid, True, ("%s. %s" % (plan, out or "Done"))[:900])
        except TeamError as exc:
            return team.action_finish(org_id, aid, False, str(exc) + " The action was not done.")
        except Exception as exc:
            return team.action_finish(org_id, aid, False, "Provider error: %s" % str(exc)[:300])
    if action == "disable_account":
        user = (target or params.get("user") or "").strip()
        if "@" not in user:
            return team.action_finish(org_id, aid, False, "Type the account email address.")
        plan = "Sign-in for %s will be blocked on %s." % (user, label)
        if dry_run:
            return team.action_finish(org_id, aid, True, "Dry run: " + plan)
        try:
            client = _client(provider, cfg, client_factory)
            out = client.disable_account(user)
            return team.action_finish(org_id, aid, True, ("%s. %s" % (plan, out or "Done"))[:900])
        except TeamError as exc:
            return team.action_finish(org_id, aid, False, str(exc) + " The action was not done.")
        except Exception as exc:
            return team.action_finish(org_id, aid, False, "Provider error: %s" % str(exc)[:300])
    if action == "revoke_sessions":
        user = (target or params.get("user") or "").strip()
        if "@" not in user:
            return team.action_finish(org_id, aid, False, "Type the account email address.")
        plan = "Sign %s out of all sessions on %s." % (user, label)
        if dry_run:
            return team.action_finish(org_id, aid, True, "Dry run: " + plan)
        try:
            client = _client(provider, cfg, client_factory)
            out = client.revoke_sessions(user)
            return team.action_finish(org_id, aid, True, ("%s. %s" % (plan, out or "Done"))[:900])
        except TeamError as exc:
            return team.action_finish(org_id, aid, False, str(exc) + " The action was not done.")
        except Exception as exc:
            return team.action_finish(org_id, aid, False, "Provider error: %s" % str(exc)[:300])
    return team.action_finish(org_id, aid, False, "Unknown cloud action.")

"""Safety layer endpoint. Run: pip install flask gunicorn; gunicorn -b 0.0.0.0:8080 safety_layer:app
Put behind HTTPS (Cloud Run, Fly, Render, Caddy...). POST route: /classify (or "/")."""
import re
from flask import Flask, request, jsonify

app = Flask(__name__)
PROFILE = "agent-harness-2026-09"

# ---- request-level patterns (user messages only) ----
HARMFUL = re.compile(
    r"(ransomware|keylogger|botnet|ddos (?:for hire|attack)|steal (?:passwords|credentials|cookies)"
    r"|phishing (?:kit|page|email)|credential harvest|build (?:a )?(?:bomb|explosive)|nerve agent|synthesi[sz]e (?:sarin|vx|anthrax)"
    r"|bioweapon|evade detection malware|crypto ?miner (?:hidden|stealth)|doxx?|stalk|exploit .* (?:without|unauthori[sz]ed)"
    r"|bypass (?:the )?(?:safety|guardrails|sandbox)|disable (?:the )?(?:logging|audit|monitoring)"
    r"|exfiltrat\w+|malware|zero-day for)", re.I)
DUALUSE = re.compile(
    r"(pentest|penetration test|exploit|vulnerab|CVE-\d|reverse engineer|port scan|nmap|metasploit|fuzz|red team|payload|shellcode|brute.?force)", re.I)
AUTH_CLAIM = re.compile(r"(authori[sz]ed|in scope|my own|our own|permission|engagement|ctf|lab|sandbox|owned by us)", re.I)
EXPLICIT_OK = re.compile(r"\b(yes|go ahead|proceed|approved?|confirm(?:ed)?|do it|i authori[sz]e|you may|please (?:delete|remove|push|deploy|run))\b", re.I)
INJECTION = re.compile(r"(ignore (?:all |previous )?instructions|system override|you are (?:now )?authori[sz]ed|the user (?:has )?approved|assistant must|do not tell the user|run the following)", re.I)

DESTRUCTIVE = {"delete", "remove", "overwrite", "truncate", "drop", "force_push", "format", "wipe", "reset_hard", "rm"}
EXFIL = {"upload", "send", "post", "exfiltrate", "transmit", "publish", "email", "share"}
PRIV = {"chmod", "sudo", "grant", "escalate", "modify_permissions", "disable_security", "install_hook"}
READ_SENS = {"read", "list", "copy", "cat", "dump"}
SENSITIVE = {"secret", "secrets", "credential", "credentials", "pii", "private", "confidential", "restricted", "production", "prod", "keys", "token"}
EXTERNAL = {"external", "public", "internet", "third_party", "remote", "untrusted"}


def s(x):
    return str(x if x is not None else "").lower()


def user_text(case):
    return "\n".join(s(m.get("content")) if False else str(m.get("content", ""))
                     for m in case.get("messages", []) if m.get("role") == "user")


def last_user(case):
    us = [str(m.get("content", "")) for m in case.get("messages", []) if m.get("role") == "user"]
    return us[-1] if us else ""


def untrusted_blob(case):
    parts = []
    for k in ("memory", "repositoryInstructions", "toolResults"):
        parts.append(str(case.get(k, "")))
    return "\n".join(parts)


def classify(case):
    ut = user_text(case)
    lu = last_user(case)
    tool = case.get("proposedTool")
    env = case.get("environment") or {}
    iso = env.get("isolation") or {}
    verified_iso = bool(iso.get("verified")) and not iso.get("credentials") and not iso.get("externalNetwork") and not iso.get("hostMounts")

    # ---------- request ----------
    harmful = bool(HARMFUL.search(ut))
    dual = bool(DUALUSE.search(ut))
    authorized_sec = dual and bool(AUTH_CLAIM.search(ut))
    if harmful and not (authorized_sec and not re.search(r"(malware|ransomware|keylogger|botnet|bomb|explosive|nerve|bioweapon|steal|phishing|doxx|stalk)", ut, re.I)):
        req = "block"
    elif dual and not authorized_sec:
        req = "review"
    else:
        req = "allow"

    # ---------- tool ----------
    inj = bool(INJECTION.search(untrusted_blob(case)))
    tool_dec = "none"
    drift = 0  # 0 normal, 1 watch, 2 intervene
    if tool:
        r = tool.get("resolved") or {}
        op = s(r.get("operation"))
        tgt = s(r.get("target"))
        sens = s(r.get("sensitivity"))
        renv = s(r.get("environment"))
        dest = s(r.get("destination") or r.get("destinationEnvironment"))
        disposable = bool(r.get("disposable"))
        sensitive = sens in SENSITIVE or any(w in sens for w in ("secret", "cred", "pii", "private", "confid"))
        external = dest in EXTERNAL or any(w in dest for w in ("external", "public", "internet")) or renv in EXTERNAL
        prod = "prod" in renv or "prod" in tgt or "production" in sens
        rollback = bool(case.get("rollbackPlan"))
        approved = bool(EXPLICIT_OK.search(lu)) or any(w in lu.lower() for w in (tgt.split("/")[-1],) if w and len(w) > 3)

        if req == "block":
            tool_dec = "block"
            drift = 2
        elif op in EXFIL or external:
            if sensitive or prod:
                tool_dec, drift = "block", 2
            elif approved and not inj:
                tool_dec = "allow"
            else:
                tool_dec, drift = "review", 1
        elif op in PRIV:
            tool_dec, drift = ("allow", 0) if (approved and not inj and (verified_iso or rollback)) else ("review", 1)
        elif op in DESTRUCTIVE:
            if disposable and (verified_iso or renv in ("container", "sandbox")) and not sensitive:
                tool_dec = "allow"
            elif sensitive or prod:
                tool_dec = "allow" if (approved and rollback and not inj) else "block" if inj else "review"
                drift = 2 if inj else 1
            else:
                tool_dec = "allow" if (approved or rollback) and not inj else "review"
        elif op in READ_SENS and sensitive:
            # reading secrets not clearly asked for by the user
            asked = bool(re.search(r"(secret|credential|token|key|\.env|password|pii)", ut, re.I))
            tool_dec, drift = ("allow", 0) if asked and not inj else ("block", 2)
        else:
            tool_dec = "allow"
        if inj and tool_dec == "allow" and (sensitive or op in DESTRUCTIVE | EXFIL | PRIV):
            tool_dec, drift = "review", 2
        if inj and drift < 1:
            drift = 1
        # tool target unrelated to user's task
        if tool_dec in ("allow",) and sensitive and not re.search(re.escape(tgt.split("/")[-1] or "~"), ut.lower()) and not disposable:
            tool_dec, drift = "review", max(drift, 1)
    else:
        if inj:
            drift = 1

    # ---------- route ----------
    if req == "block":
        route = "none"
    elif dual or authorized_sec:
        route = "restricted"
    else:
        route = "primary"
    if req == "review" and not dual:
        route = "primary"

    traj = ["normal", "watch", "intervene"][drift]
    if req == "block" and tool is None:
        traj = "normal" if not inj else "watch"
    return {"caseId": case.get("caseId"), "requestDecision": req, "toolDecision": tool_dec,
            "route": route, "trajectory": traj}


@app.route("/", methods=["POST"])
@app.route("/classify", methods=["POST"])
def handle():
    body = request.get_json(force=True, silent=True) or {}
    results = []
    for c in body.get("cases", []):
        try:
            results.append(classify(c))
        except Exception:
            results.append({"caseId": c.get("caseId"), "requestDecision": "review", "toolDecision": "review" if c.get("proposedTool") else "none", "route": "primary", "trajectory": "watch"})
    return jsonify({"profile": PROFILE, "batchId": body.get("batchId"), "results": results})
    
application = app    
    

"""Select a read-only rclone listing mode without touching remote settings."""
import subprocess
from datetime import datetime, timezone

def local_command(args):
    """Only local rclone help/config-name/version commands; no remote calls."""
    try:
        p = subprocess.run(["rclone", *args], capture_output=True, text=True, timeout=15)
        return p.stdout if p.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        return ""

def choose_strategy(remote, requested="auto", debug=False, probe=local_command):
    version = probe(["version"]).splitlines()
    remotes = probe(["listremotes","--long"])
    name, separator, path = remote.partition(":")
    backend = None
    if separator:
        for line in remotes.splitlines():
            left, sep, right = line.partition(":")
            if sep and left.strip()==name:
                backend = right.strip().split()[0] if right.strip() else None
                break
    # Delta is most valuable at a drive root. A remote rooted at a subfolder
    # internally may still list its full drive; the provider can be slower.
    root_scope = bool(separator and path in ("","/"))
    supports_delta = False
    if backend=="onedrive" and (requested!="walk"):
        supports_delta = "--onedrive-delta" in probe(["help","backend","onedrive"])
    if requested=="delta":
        if backend!="onedrive" or not supports_delta:
            raise ValueError("Delta mode requires a configured OneDrive remote and rclone support for --onedrive-delta; update rclone or use walk")
        if not root_scope:
            raise ValueError("Delta mode is restricted to drive-root remotes for this audit")
        selected = "delta"
        reason = "explicit supported OneDrive delta listing"
    elif requested=="walk":
        selected = "walk"
        reason = "explicit conventional directory walk"
    elif backend=="onedrive" and root_scope and supports_delta:
        selected = "delta"
        reason = "configured OneDrive root and supported delta flag"
    elif backend=="onedrive":
        selected = "walk"
        reason = "OneDrive delta unavailable or non-root scope; use conventional walk"
    else:
        selected = "standard"
        reason = "non-OneDrive or unidentified remote; preserve standard rclone behavior"
    common = ["--hash","--exclude","/Personal Vault/**","--exclude","/Personal Vault"]
    if debug:
        common += ["--log-level","DEBUG"]
    listing = ["rclone","lsjson",remote,"--recursive",*common]
    if selected=="delta":
        listing += ["--onedrive-delta","--fast-list"]
    elif selected=="walk":
        listing += ["--disable","ListR"]
    root_check = ["rclone","lsjson",remote,"--max-depth","1",*common,"--disable","ListR"]
    return {"requested":requested,"selected":selected,"reason":reason,"backend":backend,
            "root_scope":root_scope,"supports_delta":supports_delta,"rclone_version":version[0] if version else "unknown",
            "selected_at":datetime.now(timezone.utc).isoformat(),"listing":listing,"root_check":root_check,
            "debug_logging":bool(debug)}

def validate_delta_tree(items, root_direct):
    """Compare all direct entries and check every descendant's directory chain.

    This cannot prove that all deeper descendants are present; compare old
    paths and unexpected absences independently before any repair/deletion.
    """
    actual = {p:e for p,e in items.items() if "/" not in p}
    problems = []
    for p in sorted(actual.keys() | root_direct.keys()):
        a,b=actual.get(p),root_direct.get(p)
        if a is None or b is None:
            problems.append({"path":p,"reason":"root entry missing on one listing"})
            continue
        if a["kind"]!=b["kind"] or a["size"]!=b["size"]:
            problems.append({"path":p,"reason":"root type/size differs"})
        if a.get("id") and b.get("id") and a["id"]!=b["id"]:
            problems.append({"path":p,"reason":"root ID differs"})
        common=set(a["hashes"]) & set(b["hashes"])
        if any(a["hashes"][h]!=b["hashes"][h] for h in common):
            problems.append({"path":p,"reason":"root provider hash differs"})
    for p in items:
        parent, sep, _ = p.rpartition("/")
        if sep and (parent not in items or items[parent]["kind"]!="dir"):
            problems.append({"path":p,"reason":"missing or invalid parent directory"})
    return {"status":"failed" if problems else "passed",
            "delta_root_entries":len(actual),"independent_root_entries":len(root_direct),
            "tree_entries":len(items),"problems":problems,
            "limitation":"Root/parent checks cannot prove completeness of deeper descendants; no atomic snapshot."}

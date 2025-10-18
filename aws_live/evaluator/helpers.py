from datetime import datetime, timezone

def any_(seq, pred=lambda x: x):
    return any(pred(x) for x in seq or [])

def all_(seq, pred=lambda x: x):
    seq = seq or []
    return len(seq) > 0 and all(pred(x) for x in seq)

def exists(v):  # not None / not empty
    if v is None: return False
    if isinstance(v, (list, dict, set, tuple)): return len(v) > 0
    return True

def days_ago(ts_iso):
    if not ts_iso: return 10**9
    
    # Handle both string and integer inputs
    if isinstance(ts_iso, int):
        # Unix timestamp
        dt = datetime.fromtimestamp(ts_iso, tz=timezone.utc)
    elif isinstance(ts_iso, str):
        # ISO format string
        dt = datetime.fromisoformat(ts_iso.replace("Z","+00:00")).astimezone(timezone.utc)
    else:
        return 10**9
    
    return (datetime.now(timezone.utc) - dt).days

def days_from_now(ts_iso):
    if not ts_iso: return -10**9
    dt = datetime.fromisoformat(ts_iso.replace("Z","+00:00")).astimezone(timezone.utc)
    return (dt - datetime.now(timezone.utc)).days

def starts_with(s, prefix): return (s or "").startswith(prefix)

def coalesce(*args):
    """Return the first non-None value from the arguments"""
    for arg in args:
        if arg is not None:
            return arg
    return None

# expose into the eval context as: any(), all(), exists(), days_ago(), days_from_now(), starts_with(), coalesce(), len()
# Note: 'all' and 'any' are handled by the RulesEngine class methods, not here
EVAL_HELPERS = {
  "exists": exists,
  "days_ago": days_ago, "days_from_now": days_from_now,
  "starts_with": starts_with, "coalesce": coalesce,
  "len": len
}


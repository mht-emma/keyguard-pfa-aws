import sqlite3, json
c = sqlite3.connect("data/keyguard.db")
for (p,) in c.execute("select payload from raw_events"):
    r = json.loads(p)
    if r.get("errorCode") and r.get("userIdentity", {}).get("userName") == "keyguard-reader":
        print(r["eventTime"], r["eventName"], r["errorCode"], r.get("errorMessage", "")[:150])
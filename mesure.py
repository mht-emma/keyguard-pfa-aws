import sqlite3
c = sqlite3.connect("data/keyguard.db")
q = """
select a.alert_id, a.username, r.event_time, r.source, r.received_at,
       a.created_at, x.action, x.done_at
from alerts a
join raw_events r on r.event_id = a.event_id
left join actions x on x.alert_id = a.alert_id
where a.level = 'CRITIQUE'
order by a.alert_id
"""
for row in c.execute(q):
    print(row)
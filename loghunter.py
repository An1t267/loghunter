# loghunter.py - detects SSH brute force, account creation, and SQL injection

LOG_FILE = "sample_auth.log"
WEB_LOG = "sample_web.log"
FAIL_THRESHOLD = 3

# --- read the auth log ---
with open(LOG_FILE, "r") as f:
    lines = f.readlines()

failed_counts = {}
successful_ips = set()
new_users = []
privilege_grants = []

for line in lines:
    if "Failed password" in line:
        ip = line.split("from ")[1].split(" ")[0]
        failed_counts[ip] = failed_counts.get(ip, 0) + 1
    elif "Accepted password" in line:
        ip = line.split("from ")[1].split(" ")[0]
        successful_ips.add(ip)
    elif "new user" in line:
        name = line.split("name=")[1].split(",")[0]
        new_users.append(name)
    elif "add '" in line and "to group" in line:
        user = line.split("add '")[1].split("'")[0]
        group = line.split("group '")[1].split("'")[0]
        privilege_grants.append((user, group))

# --- read the web log and scan for SQL injection ---
import re  # regex library (put this line at the very top of the file, with the other settings)

# each pattern describes a *shape* of SQL injection, not exact text
SQLI_PATTERNS = {
    "boolean (OR/AND x=x)": r"(?i)(or|and)\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+",
    "UNION SELECT":         r"(?i)union\s+select",
    "SQL comment":          r"(--|#|/\*)",
    "stacked query":        r";\s*(drop|insert|update|delete|select)",
    "always-true quote":    r"(?i)['\"]\s*or\s*['\"]?\d",
}
sqli_attempts = []

with open(WEB_LOG, "r") as wf:
    web_lines = wf.readlines()

for line in web_lines:
    for label, pattern in SQLI_PATTERNS.items():
        if re.search(pattern, line):
            ip = line.split(" ")[0]
            sqli_attempts.append((ip, label, line.strip()))
            break

# --- print results ---
print("=== LogHunter Results ===\n")

for ip, count in failed_counts.items():
    if count >= FAIL_THRESHOLD:
        print(f"[ALERT] Possible brute force from {ip}: {count} failed logins")
        if ip in successful_ips:
            print(f"        >> CRITICAL: {ip} eventually logged in successfully!")

for name in new_users:
    print(f"[ALERT] New account created: '{name}'")

for user, group in privilege_grants:
    print(f"[ALERT] User '{user}' added to '{group}' group (privilege change)")
    if group in ("sudo", "admin", "wheel", "root"):
        print(f"        >> CRITICAL: '{group}' grants administrative access!")

for ip, label, suspicious_line in sqli_attempts:
    print(f"[ALERT] Possible SQL injection ({label}) from {ip}")
    print(f"        >> {suspicious_line}")

# --- summary ---
total_alerts = (
    sum(1 for c in failed_counts.values() if c >= FAIL_THRESHOLD)
    + len(new_users)
    + len(privilege_grants)
    + len(sqli_attempts)
)

print("\n=== Summary ===")
print(f"Total alerts: {total_alerts}")
print(f"Brute-force IPs flagged: {sum(1 for c in failed_counts.values() if c >= FAIL_THRESHOLD)}")
print(f"New accounts detected: {len(new_users)}")
print(f"Privilege changes detected: {len(privilege_grants)}")
print(f"SQL injection attempts detected: {len(sqli_attempts)}")
if total_alerts == 0:
    print("No suspicious activity found.")
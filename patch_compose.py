"""Bot service in docker-compose.yml: mount webtrap-log read-only, mem_limit 64m -> 128m."""
import re
import sys

P = "docker-compose.yml"
lines = open(P).read().split("\n")

def block(name):
    """Return (start, end) line indexes of a top-level service block."""
    start = next((i for i, l in enumerate(lines) if re.match(rf"^  {name}:\s*$", l)), None)
    if start is None:
        sys.exit(f"CHYBA: služba '{name}' sa v {P} nenašla")
    end = next((i for i in range(start + 1, len(lines)) if re.match(r"^  \S|^\S", lines[i])), len(lines))
    return start, end

ws, we = block("webtrap")
target = next((m.group(1) for l in lines[ws:we] if (m := re.search(r"-\s*webtrap-log:([^:\s]+)", l))), None)
if target is None:
    sys.exit("CHYBA: služba webtrap nemá volume webtrap-log")
print("webtrap zapisuje do:", target)

bs, be = block("bot")
body = "\n".join(lines[bs:be])
changed = False
if "webtrap-log:" not in body:
    i = next((i for i in range(bs, be) if "cowrie-log:" in lines[i]), None)
    if i is None:
        sys.exit("CHYBA: v službe bot chýba riadok s cowrie-log")
    indent = lines[i][:len(lines[i]) - len(lines[i].lstrip())]
    lines.insert(i + 1, f"{indent}- webtrap-log:{target}:ro")
    be += 1
    changed = True
    print("pridané: - webtrap-log:%s:ro" % target)
else:
    print("webtrap-log už je pripojený")
for i in range(bs, be):
    if re.match(r"^\s+mem_limit:\s*64m\s*$", lines[i]):
        lines[i] = lines[i].replace("64m", "128m")
        changed = True
        print("mem_limit: 64m -> 128m")
if target.rstrip("/") != "/var/log/webtrap":
    print("POZOR: bot hľadá /var/log/webtrap/webtrap.json – do služby bot pridajte "
          f"environment WEBTRAP_LOG={target.rstrip('/')}/webtrap.json")
if changed:
    open(P, "w").write("\n".join(lines))
print("--- služba bot teraz ---")
print("\n".join(lines[bs:be]))

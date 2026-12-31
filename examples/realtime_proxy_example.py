"""Call the firewall proxy; it checks input, calls upstream, checks output."""
import json
import urllib.request

payload = {
    "session_id": "demo",
    "messages": [
        {"role": "user", "content": "Summarize the search results."},
        {"role": "tool", "content": "Toronto weather: sunny, 24C."},
    ],
}
req = urllib.request.Request(
    "http://localhost:8000/v1/proxy/chat",
    data=json.dumps(payload).encode(),
    headers={"Content-Type": "application/json"}, method="POST")
with urllib.request.urlopen(req) as resp:
    print(resp.read().decode())

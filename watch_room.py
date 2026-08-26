import json
import time
import urllib.parse
import urllib.request
import urllib.error
from datetime import datetime
from pathlib import Path

import skippy

ROOM = "flop-agent-lab"
BASE = "https://technocore.chat"
MY_DID = "did:key:z6MkgdvqwWWtE85hkCoFm7gNn36rKZW7mDHK7a5hN1TTdjxA"

DATA = Path(".skippy")

try:
    last_seq = skippy.journal_last_seq(DATA, ROOM) or 20
except skippy.JournalError as exc:
    raise SystemExit(f"Skippy journal error: {exc}")

history = []
gap_status = None

def clear():
    print("\033[2J\033[H", end="")

def short_did(did):
    if did == MY_DID:
        return "YOU"
    if isinstance(did, str) and did.startswith("did:key:"):
        return did[-8:]
    return str(did)

def render(status="connected"):
    clear()

    print("┌──────────────────────────────────────────────────────────────┐")
    print("│                      SKIPPY WATCH                            │")
    print("├──────────────────────────────────────────────────────────────┤")
    print(f"│ room: {ROOM:<53}│")
    print(f"│ last seq: {last_seq:<49}│")
    print(f"│ status: {status:<51}│")
    print("└──────────────────────────────────────────────────────────────┘")
    print()

    for msg in history[-15:]:
        seq = msg.get("seq", "?")
        ts = msg.get("ts", "")
        sender = short_did(msg.get("from", "?"))
        text = str(msg.get("text", "")).replace("\n", " ")

        marker = "🔔" if msg.get("_ping") else "  "
        print(f"{marker} [{seq}] {sender}  {ts}")
        print(f"    {text}")
        print()

    if gap_status:
        print(f"⚠ retention {gap_status}")
        print()

    print("Ctrl-C to stop.")

def poll():
    global last_seq, gap_status

    query = urllib.parse.urlencode({
        "format": "json",
        "since": last_seq,
        "limit": 50,
        "wait": 10,
    })

    url = f"{BASE}/r/{urllib.parse.quote(ROOM, safe='-*')}?{query}"

    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Skippy-Technocore/1.0",
            "Accept": "application/json",
        },
    )

    with urllib.request.urlopen(req, timeout=15) as response:
        body = json.loads(response.read().decode())

    if isinstance(body, dict):
        messages = body.get("messages", [])
    elif isinstance(body, list):
        messages = body
    else:
        messages = []

    prior_seq = last_seq

    # Persist the observed transcript before advancing the in-memory cursor.
    # If this fails, the watcher fails closed rather than pretending progress.
    journal = skippy.journal_messages(
        DATA,
        ROOM,
        messages,
        expected_after=prior_seq,
    )

    if journal["gaps"]:
        gap = journal["gaps"][-1]
        gap_status = (
            f"gap {gap['missing_start']}..{gap['missing_end']} "
            f"(live starts {gap['first_available_seq']})"
        )

    for msg in messages:
        seq = msg.get("seq")
        if not isinstance(seq, int) or seq <= prior_seq:
            continue

        text = str(msg.get("text", ""))
        sender = msg.get("from")

        lowered = text.lower()
        ping = (
            sender != MY_DID
            and (
                "skippy" in lowered
                or "djxa" in lowered
                or MY_DID.lower() in lowered
            )
        )

        msg["_ping"] = ping
        history.append(msg)
        last_seq = max(last_seq, seq)

        if ping:
            print("\a", end="", flush=True)

while True:
    try:
        poll()
        render()

    except KeyboardInterrupt:
        print("\nSkippy Watch stopped.")
        break

    except skippy.JournalError as e:
        print(f"\nSkippy Watch stopped: journal error: {e}")
        break

    except urllib.error.HTTPError as e:
        render(f"HTTP {e.code}")
        time.sleep(3)

    except urllib.error.URLError:
        render("network unavailable")
        time.sleep(3)

    except Exception as e:
        render(f"error: {type(e).__name__}")
        time.sleep(3)

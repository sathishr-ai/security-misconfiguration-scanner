"""Start both lab targets: vulnerable on :5001, hardened on :5002."""
import os
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hardened_app import create_hardened_app  # noqa: E402
from vulnerable_app import create_vulnerable_app  # noqa: E402

if __name__ == "__main__":
    t = threading.Thread(target=lambda: create_hardened_app().run(host="127.0.0.1", port=5002), daemon=True)
    t.start()
    print("Vulnerable lab: http://127.0.0.1:5001   Hardened lab: http://127.0.0.1:5002   (Ctrl+C to stop)")
    create_vulnerable_app().run(host="127.0.0.1", port=5001)

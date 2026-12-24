"""Offline demonstration; does not open URLs."""
import json
from guard import evaluate, receipt
origin = "https://service.example"
sample = {
    "destination": origin + "/read",
    "hops": [],
    "declared": "read",
    "observed": "read",
    "method": "GET",
    "permissions": [],
    "observation_complete": True,
}
for label, obs in (
    ("Matches stated example policy", sample),
    ("Unexpected redirect", {**sample, "hops": ["https://other.example/"]}),
    ("Incomplete observation", {**sample, "observation_complete": False}),
):
    print(label, json.dumps(receipt(evaluate(origin, obs))))

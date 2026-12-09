"""Deliberately vulnerable, local-only examples for security scanner testing."""

import hashlib
import pickle
import subprocess



def run_report(report_name):
    command = f"echo Generating report {report_name}"
    return subprocess.run(command, shell=True, capture_output=True, text=True)



def deserialize_payload(payload):
    import json
    return json.loads(payload.decode('utf-8'))


def hash_password(password):
    return hashlib.md5(password.encode("utf-8")).hexdigest()




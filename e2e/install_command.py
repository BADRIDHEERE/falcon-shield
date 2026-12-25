"""Runs UCD's install command for this system, with a code for a server that does not exist,
and checks that the agent was installed with that server and name. Only for throwaway machines."""

import base64
import json
import pathlib
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parents[1] / "backend"))
from ucd.devices import commands  # noqa: E402

CONFIG = {
    "windows": pathlib.Path(r"C:\Program Files (x86)\ossec-agent\ossec.conf"),
    "macos": pathlib.Path("/Library/Ossec/etc/ossec.conf"),
}
SHELL = {"windows": ["powershell", "-NoProfile", "-Command"], "macos": ["bash", "-c"]}

system = sys.argv[1]
part = base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("=")
code = {"ver": 1, "adr": "ucd-test.invalid", "pin": part, "key": part}
token = base64.urlsafe_b64encode(json.dumps(code, separators=(",", ":")).encode()).decode().rstrip("=")
[item] = commands(system, token, "ucd-0123456789abcdef")

done = subprocess.run([*SHELL[system], item["command"]], capture_output=True, text=True)
print(done.returncode, done.stdout[-3000:], done.stderr[-3000:])
read = ["sudo", "cat", str(CONFIG[system])] if system == "macos" else ["cmd", "/c", "type", str(CONFIG[system])]
config = subprocess.run(read, capture_output=True, text=True).stdout
for text in ("ucd-test.invalid", "ucd-0123456789abcdef"):
    assert text in config, f"{text} is not in the agent's settings:\n{config[:3000]}"
print("installed and configured")

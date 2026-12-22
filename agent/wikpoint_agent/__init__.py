"""WikPoint desktop agent: reports this device's security posture to a WikPoint server.

Collects security settings only (encryption, firewall, antivirus, updates,
exposed services). No files, browsing, messages, keystrokes, screenshots or
location. Run `python -m wikpoint_agent collect` to see exactly what is sent.
"""

__version__ = "0.1.0"

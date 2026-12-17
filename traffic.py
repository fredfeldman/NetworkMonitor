#!/usr/bin/env python3
"""Traffic watcher for this PC (normally started hidden at logon).

    python traffic.py status

Entry point kept here so scheduled tasks and shortcuts keep working;
the code lives in the netmonitor package.
"""
from netmonitor.traffic import main

if __name__ == "__main__":
    main()

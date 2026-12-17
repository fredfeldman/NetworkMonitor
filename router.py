#!/usr/bin/env python3
"""ASUS AiProtection status.

    python router.py status

Entry point kept here so scheduled tasks and shortcuts keep working;
the code lives in the netmonitor package.
"""
from netmonitor.router import main

if __name__ == "__main__":
    main()

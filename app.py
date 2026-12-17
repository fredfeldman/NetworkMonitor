#!/usr/bin/env python3
"""Network Devices dashboard.

    python app.py

Entry point kept here so scheduled tasks and shortcuts keep working;
the code lives in the netmonitor package.
"""
from netmonitor.web.app import main

if __name__ == "__main__":
    main()

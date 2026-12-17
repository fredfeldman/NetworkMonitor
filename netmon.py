#!/usr/bin/env python3
"""Home network scan (devices, ARP spoofing, DNS, listening programs, logons).

    python netmon.py --help

Entry point kept here so scheduled tasks and shortcuts keep working;
the code lives in the netmonitor package.
"""
from netmonitor.scan import main

if __name__ == "__main__":
    main()

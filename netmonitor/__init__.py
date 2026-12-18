"""netmonitor: home network intrusion monitor (Windows today, Raspberry Pi next).

Layout:
    core/      config, SQLite storage, alerts, shared helpers
    platform/  everything OS-specific (windows.py, linux.py)
    identify   what each device on the network is
    scan       periodic network scan and its checks (`netmon.py`)
    traffic    continuous traffic watcher (`traffic.py`)
    threats    threat-intelligence lists
    router     ASUS AiProtection status (`router.py`)
    web/       dashboard server and page (`app.py`)
"""
__version__ = "1.0.0"

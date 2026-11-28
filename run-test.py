"""Launcher: pins ADMIN_TOKEN before importing server, for local verification."""
import os
os.environ["ADMIN_TOKEN"] = "change-me-admin-token"
os.environ["PORT"] = os.environ.get("PORT", "3013")
import runpy
runpy.run_path("server.py", run_name="__main__")

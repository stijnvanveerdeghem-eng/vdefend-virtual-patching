"""Setup for refresh_profiles.py: which NSX Manager to refresh and how to log in."""
import os

NSX_URL = os.environ.get("NSX_URL", "https://nsx.example.com")
NSX_USER = os.environ.get("NSX_USER", "admin")

# Set the NSX_PASSWORD environment variable, or change the empty default below to your password.
NSX_PASSWORD = os.environ.get("NSX_PASSWORD", "")

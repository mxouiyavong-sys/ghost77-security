# Vercel Python entry: exposes the WSGI `app`. © 2026 M.X.
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from server import app  # noqa: E402,F401

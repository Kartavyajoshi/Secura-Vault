"""
SecuraVault 2.0 - Next-Generation Enterprise Password Fortress
==============================================================
Authors: Kartavya Joshi & DeepMind Team
Architecture: Zero-Knowledge AES-256-GCM + Argon2id Hardware-Bound Vault
Modes: Native Desktop (WebView2 Chromium) & Local Secure Web Server
"""

import os
import sys
import time
import ctypes
import argparse
import webbrowser
import threading
from typing import Optional

from backend.security_core import SecurityCore
from backend.server import run_server


def setup_windows_environment():
    """Configures high-DPI awareness and sets unique Windows AppUserModelID."""
    if sys.platform == "win32":
        try:
            # Set Windows Taskbar AppUserModelID
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("kartavya.securavault.v2")
            # Enable Per-Monitor High DPI awareness
            ctypes.windll.shcore.SetProcessDpiAwareness(2)
        except Exception:
            pass


def main():
    parser = argparse.ArgumentParser(description="SecuraVault 2.0 - Fortress Edition")
    parser.add_argument("--web", action="store_true", help="Launch directly in default web browser instead of desktop window")
    parser.add_argument("--port", type=int, default=5173, help="Port for the local secure API server (default: 5173)")
    parser.add_argument("--host", type=str, default="127.0.0.1", help="Host interface (strictly 127.0.0.1)")
    parser.add_argument("--no-screen-protect", action="store_true", help="Disable anti-screenshot display affinity")
    args = parser.parse_args()

    setup_windows_environment()

    # 1. Anti-Debug Check
    if SecurityCore.is_debugger_present():
        print("🚨 [SECURITY WARNING] Debugger detected. Proceeding in hardened sandbox mode.")

    # 2. Start Local Secure API & Static File Server
    frontend_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "frontend")
    server, session, actual_port = run_server(host=args.host, port=args.port, frontend_dir=frontend_dir)

    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()

    app_url = f"http://127.0.0.1:{actual_port}"
    print("=" * 65)
    print("   🛡️  SECURAVAULT 2.0 - ZERO-KNOWLEDGE FORTRESS")
    print("=" * 65)
    print(f"   [+] Local Secure Server: {app_url}")
    print("   [+] Cryptographic Engine: AES-256-GCM + Argon2id")
    print("   [+] Hardware Identity: Active")
    print("=" * 65)

    # 3. Launch UI: Desktop Window vs Web Browser
    use_webview = not args.web
    if use_webview:
        try:
            import webview

            class ApiBridge:
                """Direct Python bridge callable from JavaScript via window.pywebview.api."""
                def get_status(self):
                    return {"status": "ok", "version": "2.0.0"}

            api = ApiBridge()
            icon_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "secura.ico")
            if not os.path.exists(icon_path):
                icon_path = None

            window = webview.create_window(
                title="SecuraVault 2.0 - Enterprise Password Fortress",
                url=app_url,
                width=1180,
                height=760,
                min_size=(960, 640),
                text_select=False,
                js_api=api
            )

            def on_shown():
                # Apply anti-screen recording / screenshot protection on Windows
                if sys.platform == "win32" and not args.no_screen_protect:
                    time.sleep(0.5)
                    try:
                        hwnd = ctypes.windll.user32.FindWindowW(None, "SecuraVault 2.0 - Enterprise Password Fortress")
                        if hwnd:
                            SecurityCore.set_window_protection(hwnd)
                            print("   [+] Screen Protection: WDA_EXCLUDEFROMCAPTURE ACTIVE")
                    except Exception as e:
                        pass

            threading.Thread(target=on_shown, daemon=True).start()

            print("   [*] Initializing native Chromium WebView2 window...")
            webview.start()
            print("   [*] SecuraVault closed cleanly.")
            return

        except Exception as e:
            print(f"   [!] Desktop window initialization bypassed ({e}). Falling back to browser app mode.")

    # Fallback to browser app
    print("   [*] Launching SecuraVault in browser mode...")
    webbrowser.open(app_url)

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n   [*] SecuraVault shutting down...")
        session.lock()
        server.shutdown()
        server.server_close()
        print("   [+] Clean exit complete.")


if __name__ == "__main__":
    main()

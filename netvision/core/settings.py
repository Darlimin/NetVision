"""Validated, atomic storage for presentation preferences."""

import json
import os
import tempfile
from pathlib import Path


class SettingsStore:
    def __init__(self, path=None, *, enabled=True):
        self.path = (
            Path(path)
            if path is not None
            else Path(os.environ.get("APPDATA", Path.home())) / "NetVision" / "settings.json"
        )
        self.enabled = enabled

    def load(self):
        defaults = {"language": "ru", "theme": "dark", "window": {}}
        if not self.enabled:
            return defaults
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                return defaults
            defaults["language"] = (
                data.get("language") if data.get("language") in ("ru", "en") else "ru"
            )
            defaults["theme"] = (
                data.get("theme") if data.get("theme") in ("dark", "light") else "dark"
            )
            window = data.get("window")
            if (
                isinstance(window, dict)
                and all(type(window.get(key)) is int for key in ("width", "height", "x", "y"))
                and 960 <= window["width"] <= 16384
                and 680 <= window["height"] <= 16384
                and all(abs(window[key]) <= 100000 for key in ("x", "y"))
                and type(window.get("maximized")) is bool
            ):
                defaults["window"] = {
                    key: window[key] for key in ("width", "height", "x", "y", "maximized")
                }
        except (OSError, ValueError, UnicodeError):
            pass
        return defaults

    def save(self, data):
        if not self.enabled:
            return
        temporary = None
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=self.path.parent, delete=False
            ) as output:
                temporary = output.name
                json.dump(data, output, ensure_ascii=False)
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, self.path)
        except OSError:
            pass
        finally:
            if temporary and os.path.exists(temporary):
                os.unlink(temporary)

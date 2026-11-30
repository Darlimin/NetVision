from netvision.core.settings import SettingsStore


def test_settings_roundtrip_and_invalid_file(tmp_path):
    path = tmp_path / "settings.json"
    store = SettingsStore(path)
    values = {
        "language": "en",
        "theme": "light",
        "window": {"width": 1280, "height": 800, "x": 30, "y": 40, "maximized": True},
    }
    store.save(values)
    assert store.load() == values
    path.write_text("{broken", encoding="utf-8")
    assert store.load() == {"language": "ru", "theme": "dark", "window": {}}


def test_disabled_settings_never_write(tmp_path):
    path = tmp_path / "settings.json"
    store = SettingsStore(path, enabled=False)
    store.save({"theme": "light"})
    assert not path.exists()
    assert store.load()["theme"] == "dark"

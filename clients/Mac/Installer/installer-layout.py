# Параметры Finder загружает dmgbuild. Реальная ссылка /Applications нужна
# для установки перетаскиванием. Настройка не запускает Finder или приложение.
from pathlib import Path

app = Path(defines["app"])
files = [str(app)]
symlinks = {"Applications": "/Applications"}
badge_icon = str(app / "Contents/Resources/Token.icns")
background = defines["background"]
format = "ULMO"
window_rect = ((150, 150), (596, 306))
default_view = "icon-view"
arrange_by = None
show_status_bar = show_toolbar = show_pathbar = show_sidebar = show_tab_view = False
icon_size, text_size = 82, 13
icon_locations = {app.name: (151, 168), "Applications": (445, 168)}

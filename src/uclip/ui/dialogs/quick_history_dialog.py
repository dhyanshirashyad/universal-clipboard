"""Floating Quick Clipboard History picker dialog (V0.7)."""

from __future__ import annotations

from PySide6.QtCore import QEvent, QModelIndex, Qt, QTimer, Signal
from PySide6.QtGui import QCursor, QGuiApplication
from PySide6.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListView,
    QVBoxLayout,
    QWidget,
)

from uclip.history.models import HistoryEntry, HistorySearchQuery
from uclip.ui.components import ActionButton, SurfaceCard
from uclip.ui.tokens import DesignSystem
from uclip.ui.viewmodels import build_history_item_vm
from uclip.ui.views.history_view import HistoryListModel, HistoryRowDelegate


class QuickHistoryDialog(QDialog):
    """Lightweight global-hotkey / tray clipboard picker reusing V0.5 design tokens."""

    query_changed = Signal(object)  # HistorySearchQuery
    item_chosen = Signal(str, bool, int)  # item_id, plain_only, prev_hwnd

    def __init__(self, ds: DesignSystem, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._ds = ds
        self._prev_hwnd: int = 0
        self._category: str = "all"
        self._only_pinned = False
        self._direct_paste = False

        self.setWindowTitle("Quick Clipboard History")
        self.setWindowFlags(Qt.Dialog | Qt.WindowStaysOnTopHint | Qt.FramelessWindowHint)
        self.setModal(False)
        self.resize(520, 460)

        self._search_timer = QTimer(self)
        self._search_timer.setSingleShot(True)
        self._search_timer.setInterval(65)
        self._search_timer.timeout.connect(self._emit_query)

        root = QVBoxLayout(self)
        root.setContentsMargins(6, 6, 6, 6)

        card = SurfaceCard()
        layout = card.body_layout
        layout.setSpacing(8)

        # Header + Search
        top_row = QHBoxLayout()
        top_row.setSpacing(6)
        self.inp_search = QLineEdit()
        self.inp_search.setPlaceholderText("Search clipboard history... (Up/Down, Enter to recall, Esc to close)")
        self.inp_search.setClearButtonEnabled(True)
        self.inp_search.setAccessibleName("Quick clipboard history search")
        self.inp_search.textChanged.connect(lambda _t: self._search_timer.start())
        self.inp_search.installEventFilter(self)
        top_row.addWidget(self.inp_search, 1)

        self.btn_close = ActionButton("Esc", variant="secondary")
        self.btn_close.setAccessibleName("Close quick clipboard picker")
        self.btn_close.clicked.connect(self.hide)
        top_row.addWidget(self.btn_close)
        layout.addLayout(top_row)

        # Quick filter pills
        pill_row = QHBoxLayout()
        pill_row.setSpacing(4)
        self._cat_buttons: dict[str, ActionButton] = {}
        for key, label in (("all", "All"), ("plain_text", "Text"), ("image", "Images"), ("file", "Files")):
            btn = ActionButton(label, variant="secondary")
            btn.setCheckable(True)
            btn.setChecked(key == "all")
            btn.setAccessibleName(f"Quick filter {label}")
            btn.clicked.connect(lambda _chk=False, k=key: self._set_category(k))
            self._cat_buttons[key] = btn
            pill_row.addWidget(btn)
        pill_row.addStretch(1)
        self.btn_pinned = ActionButton("Pinned", variant="secondary", icon_name="pin")
        self.btn_pinned.setCheckable(True)
        self.btn_pinned.setAccessibleName("Quick filter pinned items")
        self.btn_pinned.clicked.connect(self._toggle_pinned)
        pill_row.addWidget(self.btn_pinned)
        layout.addLayout(pill_row)

        # Virtualized list
        self.model = HistoryListModel(self)
        self.delegate = HistoryRowDelegate(ds, compact=True, parent=self)
        self.list_view = QListView()
        self.list_view.setStyleSheet("QListView { background: transparent; border: none; outline: none; }")
        self.list_view.setModel(self.model)
        self.list_view.setItemDelegate(self.delegate)
        self.list_view.setUniformItemSizes(True)
        self.list_view.setAccessibleName("Quick clipboard history list")
        self.list_view.clicked.connect(self._on_clicked)
        self.list_view.doubleClicked.connect(self._on_activated)
        self.list_view.installEventFilter(self)
        layout.addWidget(self.list_view, 1)

        # Footer hint
        self.lbl_hint = QLabel("Enter: Copy to clipboard · Shift+Enter: Copy plain text · Esc: Close")
        self.lbl_hint.setProperty("role", "muted")
        layout.addWidget(self.lbl_hint)
        root.addWidget(card)

    def set_direct_paste_enabled(self, enabled: bool) -> None:
        self._direct_paste = bool(enabled)
        if enabled:
            self.lbl_hint.setText("Enter: Copy & paste into active window · Shift+Enter: Plain text · Esc: Close")
        else:
            self.lbl_hint.setText("Enter: Copy to clipboard & return focus · Shift+Enter: Plain text · Esc: Close")

    def open_popup(self, prev_hwnd: int = 0) -> None:
        self._prev_hwnd = int(prev_hwnd or 0)
        self.inp_search.clear()
        self._emit_query()

        pos = QCursor.pos()
        screen = QGuiApplication.screenAt(pos) or QGuiApplication.primaryScreen()
        if screen is not None:
            avail = screen.availableGeometry()
            x = max(avail.left() + 12, min(pos.x() - self.width() // 2, avail.right() - self.width() - 12))
            y = max(avail.top() + 12, min(pos.y() - 40, avail.bottom() - self.height() - 12))
            self.move(x, y)
        self.show()
        self.raise_()
        self.activateWindow()
        self.inp_search.setFocus()

    def set_results(self, entries: list[HistoryEntry]) -> None:
        self.model.set_items([build_history_item_vm(e) for e in entries])
        if self.model.rowCount() > 0:
            self.list_view.setCurrentIndex(self.model.index(0, 0))

    def _set_category(self, key: str) -> None:
        self._category = key
        for k, btn in self._cat_buttons.items():
            btn.setChecked(k == key)
        self._emit_query()

    def _toggle_pinned(self, checked: bool) -> None:
        self._only_pinned = checked
        self._emit_query()

    def _emit_query(self) -> None:
        ct = ""
        if self._category == "file":
            ct = "files_group"
        elif self._category != "all":
            ct = self._category
        self.query_changed.emit(
            HistorySearchQuery(
                text=self.inp_search.text().strip(),
                content_type=ct,
                pinned_only=self._only_pinned,
                sort_by="recent",
                limit=80,
            )
        )

    def _choose_current(self, *, plain_only: bool) -> None:
        idx = self.list_view.currentIndex()
        vm = self.model.item_at(idx.row()) if idx.isValid() else None
        if vm is None:
            return
        prev = self._prev_hwnd
        self.hide()
        self.item_chosen.emit(vm.item_id, plain_only, prev)

    def _on_clicked(self, index: QModelIndex) -> None:
        self.list_view.setCurrentIndex(index)

    def _on_activated(self, index: QModelIndex) -> None:
        self.list_view.setCurrentIndex(index)
        self._choose_current(plain_only=False)

    def eventFilter(self, obj, event) -> bool:  # noqa: N802
        if event.type() == QEvent.KeyPress:
            key = event.key()
            mods = event.modifiers()
            if key == Qt.Key_Escape:
                self.hide()
                return True
            if key in (Qt.Key_Return, Qt.Key_Enter):
                self._choose_current(plain_only=bool(mods & Qt.ShiftModifier))
                return True
            if obj is self.inp_search and key in (Qt.Key_Down, Qt.Key_Up):
                count = self.model.rowCount()
                if count > 0:
                    cur = self.list_view.currentIndex().row()
                    nxt = (cur + 1) % count if key == Qt.Key_Down else (cur - 1) % count
                    self.list_view.setCurrentIndex(self.model.index(nxt, 0))
                return True
        return super().eventFilter(obj, event)

"""Virtualized Clipboard History & Content Management view (V0.7)."""

from __future__ import annotations

from PySide6.QtCore import QAbstractListModel, QModelIndex, QRect, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QKeySequence, QPainter, QPixmap, QShortcut
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListView,
    QMenu,
    QPlainTextEdit,
    QSplitter,
    QStyle,
    QStyledItemDelegate,
    QVBoxLayout,
    QWidget,
)

from uclip.history.models import HistoryCollection, HistoryEntry, HistorySearchQuery
from uclip.ui.components import ActionButton, EmptyStatePanel, SectionHeader, StatusPill, SurfaceCard
from uclip.ui.icons import render_svg_pixmap
from uclip.ui.tokens import DesignSystem
from uclip.ui.viewmodels import HistoryItemVM, build_history_item_vm
from uclip.ui.views._common import tone_palette


class HistoryListModel(QAbstractListModel):
    """Lightweight virtualized list model scaling smoothly to 50,000+ history entries."""

    VM_ROLE = Qt.UserRole + 1

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._items: list[HistoryItemVM] = []

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self._items)

    def data(self, index: QModelIndex, role: int = Qt.DisplayRole):
        if not index.isValid() or not (0 <= index.row() < len(self._items)):
            return None
        vm = self._items[index.row()]
        if role == Qt.DisplayRole:
            return vm.title
        if role == Qt.ToolTipRole:
            return f"{vm.type_label} · {vm.source_summary} · {vm.size_text}"
        if role == self.VM_ROLE:
            return vm
        return None

    def set_items(self, items: list[HistoryItemVM]) -> None:
        self.beginResetModel()
        self._items = list(items)
        self.endResetModel()

    def item_at(self, row: int) -> HistoryItemVM | None:
        if 0 <= row < len(self._items):
            return self._items[row]
        return None

    def item_ids(self) -> list[str]:
        return [vm.item_id for vm in self._items]


class HistoryRowDelegate(QStyledItemDelegate):
    """Custom V0.5-token-styled row delegate for fast virtualized painting."""

    def __init__(
        self,
        ds: DesignSystem,
        *,
        compact: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._ds = ds
        self._compact = compact

    def sizeHint(self, option, index: QModelIndex) -> QSize:
        return QSize(option.rect.width(), 58 if self._compact else 68)

    def paint(self, painter: QPainter, option, index: QModelIndex) -> None:
        vm: HistoryItemVM | None = index.data(HistoryListModel.VM_ROLE)
        if vm is None:
            return

        t = self._ds.colors
        painter.save()
        painter.setRenderHint(QPainter.Antialiasing, True)

        rect = option.rect.adjusted(4, 3, -4, -3)
        selected = bool(option.state & QStyle.State_Selected)
        hovered = bool(option.state & QStyle.State_MouseOver)

        if selected:
            bg = QColor(t.accent_soft_bg)
            border = QColor(t.accent)
        elif hovered:
            bg = QColor(t.hover_bg)
            border = QColor(t.border)
        else:
            bg = QColor(t.card_bg)
            border = QColor(t.border)

        painter.setBrush(bg)
        painter.setPen(border)
        painter.drawRoundedRect(rect, 8, 8)

        # Type pill on top-left
        badge_w = 68
        badge_h = 20
        badge_rect = QRect(rect.left() + 10, rect.top() + 9, badge_w, badge_h)
        badge_fg_hex, badge_bg_hex, _bord, _ico = tone_palette(
            t,
            "warning" if vm.availability_tone == "warning" else ("accent" if vm.is_pinned else "neutral"),
        )
        painter.setBrush(QColor(badge_bg_hex))
        painter.setPen(Qt.NoPen)
        painter.drawRoundedRect(badge_rect, 5, 5)
        badge_font = QFont(option.font)
        badge_font.setPointSize(8)
        badge_font.setBold(True)
        painter.setFont(badge_font)
        painter.setPen(QColor(badge_fg_hex))
        painter.drawText(badge_rect, Qt.AlignCenter, vm.type_label[:10])

        # Flags + age on top-right
        meta_font = QFont(option.font)
        meta_font.setPointSize(8)
        painter.setFont(meta_font)
        markers: list[str] = []
        if vm.is_pinned:
            markers.append("PIN")
        if vm.is_favorite:
            markers.append("FAV")
        if vm.is_snippet:
            markers.append("SNIP")
        if vm.availability_tone == "warning":
            markers.append("MISSING")
        right_label = " · ".join(markers + [vm.age_text])
        right_rect = QRect(rect.left() + badge_w + 18, rect.top() + 9, rect.width() - badge_w - 28, badge_h)
        painter.setPen(QColor(t.text_muted))
        painter.drawText(right_rect, Qt.AlignRight | Qt.AlignVCenter, right_label)

        # Title line
        title_font = QFont(option.font)
        title_font.setPointSize(10 if not self._compact else 9)
        title_font.setWeight(QFont.DemiBold)
        painter.setFont(title_font)
        painter.setPen(QColor(t.text_primary))
        title_top = rect.top() + 9 if not self._compact else rect.top() + 8
        title_left = rect.left() + badge_w + 18
        title_w = max(80, rect.width() - badge_w - 175)
        title_rect = QRect(title_left, title_top, title_w, 22)
        elided_title = painter.fontMetrics().elidedText(vm.title, Qt.ElideRight, title_w)
        painter.drawText(title_rect, Qt.AlignLeft | Qt.AlignVCenter, elided_title)

        # Subtitle line
        sub_font = QFont(option.font)
        sub_font.setPointSize(8)
        painter.setFont(sub_font)
        painter.setPen(QColor(t.text_secondary))
        sub_parts = [vm.source_summary, vm.size_text, vm.sync_label]
        if vm.tags_text:
            sub_parts.append(vm.tags_text)
        sub_text = " · ".join(p for p in sub_parts if p)
        sub_rect = QRect(rect.left() + 10, rect.bottom() - 23, rect.width() - 20, 18)
        elided_sub = painter.fontMetrics().elidedText(sub_text, Qt.ElideRight, sub_rect.width())
        painter.drawText(sub_rect, Qt.AlignLeft | Qt.AlignVCenter, elided_sub)

        painter.restore()


class SnippetDialog(QDialog):
    """Minimal modal to save a reusable text snippet directly into Clipboard History."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("New Reusable Snippet")
        self.setMinimumWidth(420)
        layout = QVBoxLayout(self)
        layout.setSpacing(10)

        lbl_title = QLabel("Snippet title")
        lbl_title.setStyleSheet("font-weight: 600;")
        self.inp_title = QLineEdit()
        self.inp_title.setPlaceholderText("e.g., Support greeting or SSH snippet (no secrets)")
        self.inp_title.setAccessibleName("Snippet title")

        lbl_tags = QLabel("Tags (comma separated, optional)")
        lbl_tags.setStyleSheet("font-weight: 600;")
        self.inp_tags = QLineEdit()
        self.inp_tags.setPlaceholderText("work, template")
        self.inp_tags.setAccessibleName("Snippet tags")

        lbl_body = QLabel("Snippet text")
        lbl_body.setStyleSheet("font-weight: 600;")
        self.inp_body = QPlainTextEdit()
        self.inp_body.setMinimumHeight(130)
        self.inp_body.setAccessibleName("Snippet body text")

        buttons = QDialogButtonBox(QDialogButtonBox.Save | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)

        layout.addWidget(lbl_title)
        layout.addWidget(self.inp_title)
        layout.addWidget(lbl_tags)
        layout.addWidget(self.inp_tags)
        layout.addWidget(lbl_body)
        layout.addWidget(self.inp_body)
        layout.addWidget(buttons)


class HistoryView(QWidget):
    """Main Clipboard History workspace with virtualized list, search, facets, and safe inspector."""

    query_changed = Signal(object)  # HistorySearchQuery
    copy_item_requested = Signal(str, bool)  # item_id, plain_only
    delete_items_requested = Signal(list)  # list[str]
    update_metadata_requested = Signal(str, dict)  # item_id, patch dict
    create_snippet_requested = Signal(str, str, list)  # title, text, tags
    create_collection_requested = Signal(str)
    delete_collection_requested = Signal(str)
    move_to_collection_requested = Signal(list, str)  # item_ids, collection_id
    item_selected = Signal(str)
    export_backup_requested = Signal()
    restore_backup_requested = Signal()
    unlock_privacy_requested = Signal()

    def __init__(self, ds: DesignSystem, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._ds = ds
        self._privacy_locked = False
        self._entries_by_id: dict[str, HistoryEntry] = {}
        self._collections: list[HistoryCollection] = []
        self._selected_item_id: str = ""
        self._category_filter: str = "all"
        self._only_pinned = False
        self._only_favorites = False
        self._only_snippets = False
        self._raw_html_preview = False

        self._search_timer = QTimer(self)
        self._search_timer.setSingleShot(True)
        self._search_timer.setInterval(90)
        self._search_timer.timeout.connect(self.emit_query)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 20, 24, 20)
        outer.setSpacing(14)

        self.header = SectionHeader(
            "Clipboard History",
            "Search, organize, pin, and recall text, rich formatting, links, images, and files.",
        )
        self.btn_export_bak = ActionButton("Encrypted Backup", variant="secondary", icon_name="lock")
        self.btn_export_bak.setAccessibleName("Export passphrase-encrypted clipboard history backup")
        self.btn_export_bak.clicked.connect(self.export_backup_requested.emit)
        self.header.actions_layout.addWidget(self.btn_export_bak)

        self.btn_restore_bak = ActionButton("Restore", variant="ghost", icon_name="refresh")
        self.btn_restore_bak.setAccessibleName("Restore encrypted clipboard history backup")
        self.btn_restore_bak.clicked.connect(self.restore_backup_requested.emit)
        self.header.actions_layout.addWidget(self.btn_restore_bak)

        self.btn_new_snippet = ActionButton("New Snippet", variant="secondary", icon_name="tag")
        self.btn_new_snippet.setAccessibleName("Create reusable clipboard snippet")
        self.btn_new_snippet.clicked.connect(self._on_new_snippet)
        self.header.actions_layout.addWidget(self.btn_new_snippet)

        self.btn_delete_selected = ActionButton("Delete Selected", variant="danger", icon_name="trash")
        self.btn_delete_selected.setAccessibleName("Delete selected history items")
        self.btn_delete_selected.setEnabled(False)
        self.btn_delete_selected.clicked.connect(self._on_delete_selected)
        self.header.actions_layout.addWidget(self.btn_delete_selected)
        outer.addWidget(self.header)

        self._lock_card = SurfaceCard(padding=(24, 22, 24, 22))
        self._lock_card.hide()
        hl_title = QLabel("Clipboard History Vault Locked")
        hl_title.setProperty("role", "heading")
        hl_sub = QLabel("Unlock with Windows Hello or your passcode to inspect, search, paste, or back up history.")
        hl_sub.setProperty("role", "muted")
        hl_sub.setWordWrap(True)
        self.btn_unlock_hist = ActionButton("Unlock Clipboard History", variant="primary", icon_name="lock")
        self.btn_unlock_hist.setAccessibleName("Unlock Clipboard History")
        self.btn_unlock_hist.clicked.connect(self.unlock_privacy_requested.emit)
        self._lock_card.body_layout.addWidget(hl_title)
        self._lock_card.body_layout.addWidget(hl_sub)
        self._lock_card.body_layout.addWidget(self.btn_unlock_hist, 0, Qt.AlignmentFlag.AlignLeft)
        outer.addWidget(self._lock_card)

        # Search & filters bar
        self._filter_card = SurfaceCard()
        filter_card = self._filter_card
        top_search = QHBoxLayout()
        top_search.setSpacing(8)
        self.inp_search = QLineEdit()
        self.inp_search.setPlaceholderText("Search text, filenames, #tags, apps, or domains (Ctrl+F)...")
        self.inp_search.setClearButtonEnabled(True)
        self.inp_search.setAccessibleName("Search clipboard history")
        self.inp_search.textChanged.connect(lambda _t: self._search_timer.start())
        top_search.addWidget(self.inp_search, 1)

        self.cmb_device = QComboBox()
        self.cmb_device.setAccessibleName("Filter history by device")
        self.cmb_device.addItem("All Devices", "")
        self.cmb_device.currentIndexChanged.connect(lambda _i: self.emit_query())
        top_search.addWidget(self.cmb_device)

        self.cmb_collection = QComboBox()
        self.cmb_collection.setAccessibleName("Filter history by collection")
        self.cmb_collection.addItem("All Collections", "")
        self.cmb_collection.currentIndexChanged.connect(lambda _i: self.emit_query())
        top_search.addWidget(self.cmb_collection)

        self.cmb_sort = QComboBox()
        self.cmb_sort.setAccessibleName("Sort clipboard history")
        for key, label in (
            ("recent", "Most Recent"),
            ("oldest", "Oldest First"),
            ("most_used", "Most Used"),
            ("size", "Largest"),
        ):
            self.cmb_sort.addItem(label, key)
        self.cmb_sort.currentIndexChanged.connect(lambda _i: self.emit_query())
        top_search.addWidget(self.cmb_sort)
        filter_card.body_layout.addLayout(top_search)

        pills_row = QHBoxLayout()
        pills_row.setSpacing(6)
        self._cat_buttons: dict[str, ActionButton] = {}
        for key, label in (
            ("all", "All"),
            ("plain_text", "Text"),
            ("rich_text", "Rich/HTML"),
            ("link", "Links"),
            ("image", "Images"),
            ("file", "Files"),
        ):
            btn = ActionButton(label, variant="secondary")
            btn.setCheckable(True)
            btn.setChecked(key == "all")
            btn.setAccessibleName(f"Filter history by {label}")
            btn.clicked.connect(lambda _chk=False, k=key: self._set_category(k))
            self._cat_buttons[key] = btn
            pills_row.addWidget(btn)

        pills_row.addStretch(1)

        self.btn_filter_pinned = ActionButton("Pinned", variant="secondary", icon_name="pin")
        self.btn_filter_pinned.setCheckable(True)
        self.btn_filter_pinned.setAccessibleName("Filter pinned history items")
        self.btn_filter_pinned.clicked.connect(lambda chk: self._toggle_flag_filter("pinned", chk))
        pills_row.addWidget(self.btn_filter_pinned)

        self.btn_filter_fav = ActionButton("Favorites", variant="secondary", icon_name="star")
        self.btn_filter_fav.setCheckable(True)
        self.btn_filter_fav.setAccessibleName("Filter favorite history items")
        self.btn_filter_fav.clicked.connect(lambda chk: self._toggle_flag_filter("fav", chk))
        pills_row.addWidget(self.btn_filter_fav)

        self.btn_filter_snip = ActionButton("Snippets", variant="secondary", icon_name="tag")
        self.btn_filter_snip.setCheckable(True)
        self.btn_filter_snip.setAccessibleName("Filter reusable snippets")
        self.btn_filter_snip.clicked.connect(lambda chk: self._toggle_flag_filter("snip", chk))
        pills_row.addWidget(self.btn_filter_snip)

        self.lbl_count = QLabel("0 items")
        self.lbl_count.setProperty("role", "muted")
        pills_row.addWidget(self.lbl_count)
        filter_card.body_layout.addLayout(pills_row)
        outer.addWidget(filter_card)

        # Split pane: Virtualized List (left) + Safe Preview & Inspector (right)
        self._splitter = QSplitter(Qt.Horizontal)
        splitter = self._splitter
        splitter.setHandleWidth(10)
        splitter.setStyleSheet("QSplitter::handle { background: transparent; }")
        splitter.setChildrenCollapsible(False)

        list_container = QWidget()
        list_layout = QVBoxLayout(list_container)
        list_layout.setContentsMargins(0, 0, 6, 0)
        list_layout.setSpacing(6)

        self.list_model = HistoryListModel(self)
        self.list_delegate = HistoryRowDelegate(ds, compact=False, parent=self)
        self.list_view = QListView()
        self.list_view.setStyleSheet("QListView { background: transparent; border: none; outline: none; }")
        self.list_view.setModel(self.list_model)
        self.list_view.setItemDelegate(self.list_delegate)
        self.list_view.setUniformItemSizes(True)
        self.list_view.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.list_view.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.list_view.setMouseTracking(True)
        self.list_view.setContextMenuPolicy(Qt.CustomContextMenu)
        self.list_view.setAccessibleName("Clipboard history list")
        self.list_view.selectionModel().selectionChanged.connect(self._on_selection_changed)
        self.list_view.doubleClicked.connect(self._on_double_click)
        self.list_view.customContextMenuRequested.connect(self._on_context_menu)
        list_layout.addWidget(self.list_view, 1)

        self.empty_panel = EmptyStatePanel(
            "history",
            "No clipboard history items match",
            "Copy text, links, images, or files to capture them locally, or adjust your active filters.",
        )
        list_layout.addWidget(self.empty_panel, 1)
        self.empty_panel.hide()
        splitter.addWidget(list_container)

        # Inspector pane
        self.inspector_card = SurfaceCard()
        ins_layout = self.inspector_card.body_layout
        ins_layout.setSpacing(10)

        head_row = QHBoxLayout()
        self.lbl_ins_title = QLabel("Select an item to inspect")
        self.lbl_ins_title.setProperty("role", "subtitle")
        self.lbl_ins_title.setWordWrap(True)
        head_row.addWidget(self.lbl_ins_title, 1)
        self.status_avail = StatusPill("Local", icon_name="info")
        head_row.addWidget(self.status_avail)
        ins_layout.addLayout(head_row)

        self.lbl_ins_meta = QLabel("")
        self.lbl_ins_meta.setProperty("role", "muted")
        self.lbl_ins_meta.setWordWrap(True)
        ins_layout.addWidget(self.lbl_ins_meta)

        self.lbl_warning = QLabel("")
        self.lbl_warning.setWordWrap(True)
        self.lbl_warning.setProperty("role", "warning")
        self.lbl_warning.hide()
        ins_layout.addWidget(self.lbl_warning)

        self.lbl_thumb = QLabel()
        self.lbl_thumb.setAlignment(Qt.AlignCenter)
        self.lbl_thumb.setMinimumHeight(140)
        self.lbl_thumb.setMaximumHeight(220)
        self.lbl_thumb.hide()
        ins_layout.addWidget(self.lbl_thumb)

        self.txt_preview = QPlainTextEdit()
        self.txt_preview.setReadOnly(True)
        self.txt_preview.setPlaceholderText("Clipboard preview (read-only, script-safe)")
        self.txt_preview.setAccessibleName("Clipboard history entry preview")
        ins_layout.addWidget(self.txt_preview, 1)

        # Organization controls
        org_row = QHBoxLayout()
        org_row.setSpacing(6)
        self.btn_pin = ActionButton("Pin", variant="secondary", icon_name="pin")
        self.btn_pin.setCheckable(True)
        self.btn_pin.setAccessibleName("Pin selected item")
        self.btn_pin.clicked.connect(lambda chk: self._patch_selected({"is_pinned": chk}))
        org_row.addWidget(self.btn_pin)

        self.btn_fav = ActionButton("Favorite", variant="secondary", icon_name="star")
        self.btn_fav.setCheckable(True)
        self.btn_fav.setAccessibleName("Favorite selected item")
        self.btn_fav.clicked.connect(lambda chk: self._patch_selected({"is_favorite": chk}))
        org_row.addWidget(self.btn_fav)

        self.btn_snip = ActionButton("Snippet", variant="secondary", icon_name="tag")
        self.btn_snip.setCheckable(True)
        self.btn_snip.setAccessibleName("Mark selected item as snippet")
        self.btn_snip.clicked.connect(lambda chk: self._patch_selected({"is_snippet": chk}))
        org_row.addWidget(self.btn_snip)

        self.btn_raw_toggle = ActionButton("Plain / HTML", variant="secondary")
        self.btn_raw_toggle.setAccessibleName("Toggle extracted plain text or raw HTML preview")
        self.btn_raw_toggle.clicked.connect(self._toggle_preview_mode)
        self.btn_raw_toggle.hide()
        org_row.addWidget(self.btn_raw_toggle)
        org_row.addStretch(1)
        ins_layout.addLayout(org_row)

        # Rename & Tags
        rename_row = QHBoxLayout()
        rename_row.setSpacing(6)
        self.inp_rename = QLineEdit()
        self.inp_rename.setPlaceholderText("Custom label (preserves clipboard bytes)")
        self.inp_rename.setAccessibleName("Custom item name")
        self.btn_save_rename = ActionButton("Rename", variant="secondary")
        self.btn_save_rename.clicked.connect(
            lambda: self._patch_selected({"custom_title": self.inp_rename.text().strip()})
        )
        rename_row.addWidget(self.inp_rename, 1)
        rename_row.addWidget(self.btn_save_rename)
        ins_layout.addLayout(rename_row)

        tags_row = QHBoxLayout()
        tags_row.setSpacing(6)
        self.inp_tags = QLineEdit()
        self.inp_tags.setPlaceholderText("Tags: work, docs, code")
        self.inp_tags.setAccessibleName("Item tags")
        self.btn_save_tags = ActionButton("Save Tags", variant="secondary")
        self.btn_save_tags.clicked.connect(self._on_save_tags)
        tags_row.addWidget(self.inp_tags, 1)
        tags_row.addWidget(self.btn_save_tags)
        ins_layout.addLayout(tags_row)

        col_row = QHBoxLayout()
        col_row.setSpacing(6)
        self.cmb_move_col = QComboBox()
        self.cmb_move_col.setAccessibleName("Assign item collection")
        self.btn_move_col = ActionButton("Move", variant="secondary")
        self.btn_move_col.clicked.connect(self._on_move_to_collection)
        self.btn_new_col = ActionButton("+ Folder", variant="secondary")
        self.btn_new_col.setAccessibleName("Create history collection")
        self.btn_new_col.clicked.connect(self._on_new_collection)
        col_row.addWidget(self.cmb_move_col, 1)
        col_row.addWidget(self.btn_move_col)
        col_row.addWidget(self.btn_new_col)
        ins_layout.addLayout(col_row)

        act_row = QHBoxLayout()
        act_row.setSpacing(8)
        self.btn_copy_plain = ActionButton("Copy Plain Text", variant="secondary")
        self.btn_copy_plain.setAccessibleName("Copy plain text from selected item")
        self.btn_copy_plain.clicked.connect(lambda: self._copy_selected(plain_only=True))
        act_row.addWidget(self.btn_copy_plain)

        self.btn_copy = ActionButton("Copy to Clipboard", variant="primary", icon_name="copy")
        self.btn_copy.setAccessibleName("Copy selected item to system clipboard")
        self.btn_copy.clicked.connect(lambda: self._copy_selected(plain_only=False))
        act_row.addWidget(self.btn_copy, 1)
        ins_layout.addLayout(act_row)

        splitter.addWidget(self.inspector_card)
        splitter.setSizes([520, 400])
        outer.addWidget(splitter, 1)

        # Ctrl+F shortcut inside HistoryView
        sc_find = QShortcut(QKeySequence("Ctrl+F"), self)
        sc_find.setContext(Qt.WidgetWithChildrenShortcut)
        sc_find.activated.connect(self.focus_search)

        self._set_inspector_enabled(False)

    def set_privacy_locked(self, locked: bool) -> None:
        changed = self._privacy_locked != bool(locked)
        self._privacy_locked = bool(locked)
        self._lock_card.setVisible(self._privacy_locked)
        self._filter_card.setVisible(not self._privacy_locked)
        self._splitter.setVisible(not self._privacy_locked)
        self.btn_export_bak.setEnabled(not self._privacy_locked)
        self.btn_restore_bak.setEnabled(not self._privacy_locked)
        self.btn_new_snippet.setEnabled(not self._privacy_locked)
        if self._privacy_locked and changed:
            self.list_model.set_items([])
            self._entries_by_id.clear()
            self._selected_item_id = ""
            self.inp_search.clear()
            self._set_inspector_enabled(False)
            self.lbl_thumb.clear()
            self.inp_tags.clear()

    def focus_search(self) -> None:
        self.inp_search.setFocus()
        self.inp_search.selectAll()

    def build_query(self) -> HistorySearchQuery:
        ct_filter = ""
        if self._category_filter == "rich_text":
            ct_filter = "rich_group"
        elif self._category_filter == "file":
            ct_filter = "files_group"
        elif self._category_filter != "all":
            ct_filter = self._category_filter
        return HistorySearchQuery(
            text=self.inp_search.text().strip(),
            content_type=ct_filter,
            origin_device_id=str(self.cmb_device.currentData() or ""),
            collection_id=str(self.cmb_collection.currentData() or ""),
            pinned_only=self._only_pinned,
            favorites_only=self._only_favorites,
            snippets_only=self._only_snippets,
            sort_by=str(self.cmb_sort.currentData() or "recent"),
            limit=500,
        )

    def emit_query(self) -> None:
        self.query_changed.emit(self.build_query())

    def set_results(
        self,
        entries: list[HistoryEntry],
        *,
        total_count: int | None = None,
        collections: list[HistoryCollection] | None = None,
        known_devices: list[tuple[str, str]] | None = None,
    ) -> None:
        if collections is not None:
            self._sync_collections(collections)
        if known_devices is not None:
            self._sync_devices(known_devices)

        self._entries_by_id = {e.item_id: e for e in entries}
        vms = [build_history_item_vm(e) for e in entries]
        self.list_model.set_items(vms)

        shown = len(vms)
        if total_count is not None and total_count != shown:
            self.lbl_count.setText(f"{shown} shown of {total_count}")
        else:
            self.lbl_count.setText(f"{shown} item{'s' if shown != 1 else ''}")

        has_rows = shown > 0
        self.list_view.setVisible(has_rows)
        self.empty_panel.setVisible(not has_rows)

        if self._selected_item_id and self._selected_item_id in self._entries_by_id:
            self._populate_inspector(self._entries_by_id[self._selected_item_id], None)
        elif has_rows:
            idx = self.list_model.index(0, 0)
            self.list_view.setCurrentIndex(idx)
        else:
            self._selected_item_id = ""
            self._set_inspector_enabled(False)

    def set_inspector_preview(
        self,
        entry: HistoryEntry,
        *,
        thumbnail_bytes: bytes | None = None,
        extracted_text: str | None = None,
    ) -> None:
        self._entries_by_id[entry.item_id] = entry
        if entry.item_id == self._selected_item_id or not self._selected_item_id:
            self._selected_item_id = entry.item_id
            self._populate_inspector(entry, thumbnail_bytes, extracted_text=extracted_text)

    def _sync_collections(self, collections: list[HistoryCollection]) -> None:
        cur_filter = self.cmb_collection.currentData()
        cur_move = self.cmb_move_col.currentData()
        self._collections = list(collections)
        for combo, default_label in ((self.cmb_collection, "All Collections"), (self.cmb_move_col, "No Collection")):
            combo.blockSignals(True)
            combo.clear()
            combo.addItem(default_label, "")
            for col in self._collections:
                combo.addItem(col.name, col.collection_id)
            combo.blockSignals(False)
        idx_f = self.cmb_collection.findData(cur_filter)
        if idx_f >= 0:
            self.cmb_collection.setCurrentIndex(idx_f)
        idx_m = self.cmb_move_col.findData(cur_move)
        if idx_m >= 0:
            self.cmb_move_col.setCurrentIndex(idx_m)

    def _sync_devices(self, known_devices: list[tuple[str, str]]) -> None:
        cur = self.cmb_device.currentData()
        self.cmb_device.blockSignals(True)
        self.cmb_device.clear()
        self.cmb_device.addItem("All Devices", "")
        for did, name in known_devices:
            self.cmb_device.addItem(name, did)
        idx = self.cmb_device.findData(cur)
        if idx >= 0:
            self.cmb_device.setCurrentIndex(idx)
        self.cmb_device.blockSignals(False)

    def _set_category(self, key: str) -> None:
        self._category_filter = key
        for k, btn in self._cat_buttons.items():
            btn.setChecked(k == key)
        self.emit_query()

    def _toggle_flag_filter(self, which: str, checked: bool) -> None:
        if which == "pinned":
            self._only_pinned = checked
        elif which == "fav":
            self._only_favorites = checked
        elif which == "snip":
            self._only_snippets = checked
        self.emit_query()

    def _selected_ids(self) -> list[str]:
        rows = sorted({idx.row() for idx in self.list_view.selectionModel().selectedRows()})
        ids: list[str] = []
        for r in rows:
            vm = self.list_model.item_at(r)
            if vm is not None:
                ids.append(vm.item_id)
        return ids

    def _on_selection_changed(self) -> None:
        ids = self._selected_ids()
        self.btn_delete_selected.setEnabled(bool(ids))
        if not ids:
            self._selected_item_id = ""
            self._set_inspector_enabled(False)
            return
        self._selected_item_id = ids[0]
        entry = self._entries_by_id.get(ids[0])
        if entry is not None:
            self._populate_inspector(entry, None)
        self.item_selected.emit(ids[0])

    def _populate_inspector(
        self,
        entry: HistoryEntry,
        thumbnail_bytes: bytes | None,
        *,
        extracted_text: str | None = None,
    ) -> None:
        self._set_inspector_enabled(True)
        vm = build_history_item_vm(entry)
        self.lbl_ins_title.setText(entry.display_title())
        fg, bg, bord, ico = tone_palette(self._ds.colors, vm.availability_tone)
        self.status_avail.update_pill(vm.availability_label, fg=fg, bg=bg, border=bord, icon_name=ico)

        meta_lines = [
            f"Type: {vm.type_label} · Size: {vm.size_text} · Used {entry.use_count} time(s)",
            f"Source: {vm.source_summary} · {vm.age_text} · Sync: {vm.sync_label}",
        ]
        if entry.format_ids:
            meta_lines.append("Formats: " + ", ".join(entry.format_ids[:6]))
        self.lbl_ins_meta.setText("\n".join(meta_lines))

        if vm.availability_tone == "warning":
            self.lbl_warning.setText(
                "One or more original files are missing, moved, or unmounted on disk."
            )
            self.lbl_warning.show()
        elif vm.availability_tone in ("neutral", "danger"):
            self.lbl_warning.setText(f"Content state: {vm.availability_label}.")
            self.lbl_warning.show()
        else:
            self.lbl_warning.hide()

        if thumbnail_bytes:
            pix = QPixmap()
            if pix.loadFromData(thumbnail_bytes, "PNG"):
                scaled = pix.scaled(360, 200, Qt.KeepAspectRatio, Qt.SmoothTransformation)
                self.lbl_thumb.setPixmap(scaled)
                self.lbl_thumb.show()
            else:
                self.lbl_thumb.hide()
        elif entry.content_type.value == "image":
            self.lbl_thumb.setPixmap(render_svg_pixmap("clipboard", self._ds.colors.text_muted, 40))
            self.lbl_thumb.show()
        else:
            self.lbl_thumb.hide()

        is_rich = entry.content_type.value in ("rich_text", "html")
        self.btn_raw_toggle.setVisible(is_rich)
        self.btn_copy_plain.setEnabled(
            entry.content_type.value in ("plain_text", "rich_text", "html", "link")
        )

        if extracted_text is not None and not self._raw_html_preview:
            self.txt_preview.setPlainText(extracted_text)
        elif entry.file_paths:
            self.txt_preview.setPlainText("\n".join(entry.file_paths))
        else:
            self.txt_preview.setPlainText(entry.preview_text or "(binary or metadata-only item)")

        for btn, val in (
            (self.btn_pin, entry.is_pinned),
            (self.btn_fav, entry.is_favorite),
            (self.btn_snip, entry.is_snippet),
        ):
            btn.blockSignals(True)
            btn.setChecked(val)
            btn.blockSignals(False)

        self.inp_rename.setText(entry.custom_title)
        self.inp_tags.setText(", ".join(entry.tags))
        idx_c = self.cmb_move_col.findData(entry.collection_id)
        self.cmb_move_col.blockSignals(True)
        self.cmb_move_col.setCurrentIndex(idx_c if idx_c >= 0 else 0)
        self.cmb_move_col.blockSignals(False)

    def _set_inspector_enabled(self, enabled: bool) -> None:
        for w in (
            self.btn_pin,
            self.btn_fav,
            self.btn_snip,
            self.inp_rename,
            self.btn_save_rename,
            self.inp_tags,
            self.btn_save_tags,
            self.cmb_move_col,
            self.btn_move_col,
            self.btn_copy,
            self.btn_copy_plain,
        ):
            w.setEnabled(enabled)
        if not enabled:
            self.lbl_ins_title.setText("Select an item to inspect")
            self.lbl_ins_meta.setText("Metadata, safe preview, and organization actions appear here.")
            self.lbl_warning.hide()
            self.lbl_thumb.hide()
            self.txt_preview.clear()
            self.btn_raw_toggle.hide()

    def _toggle_preview_mode(self) -> None:
        self._raw_html_preview = not self._raw_html_preview
        if self._selected_item_id:
            self.item_selected.emit(self._selected_item_id)

    def _patch_selected(self, patch: dict[str, object]) -> None:
        if self._selected_item_id:
            self.update_metadata_requested.emit(self._selected_item_id, patch)

    def _on_save_tags(self) -> None:
        raw = self.inp_tags.text()
        tags = [t.strip().lstrip("#") for t in raw.split(",") if t.strip()]
        self._patch_selected({"tags": tags})

    def _on_move_to_collection(self) -> None:
        ids = self._selected_ids()
        if not ids and self._selected_item_id:
            ids = [self._selected_item_id]
        if ids:
            col_id = str(self.cmb_move_col.currentData() or "")
            self.move_to_collection_requested.emit(ids, col_id)

    def _on_new_collection(self) -> None:
        name, ok = QInputDialog.getText(self, "New History Collection", "Collection name:")
        if ok and name.strip():
            self.create_collection_requested.emit(name.strip())

    def _on_new_snippet(self) -> None:
        dlg = SnippetDialog(self)
        if dlg.exec() == QDialog.Accepted:
            title = dlg.inp_title.text().strip()
            body = dlg.inp_body.toPlainText()
            tags = [t.strip().lstrip("#") for t in dlg.inp_tags.text().split(",") if t.strip()]
            if body.strip():
                self.create_snippet_requested.emit(title or "Snippet", body, tags)

    def _copy_selected(self, *, plain_only: bool) -> None:
        if self._selected_item_id:
            self.copy_item_requested.emit(self._selected_item_id, plain_only)

    def _on_double_click(self, index: QModelIndex) -> None:
        vm: HistoryItemVM | None = index.data(HistoryListModel.VM_ROLE)
        if vm is not None:
            self.copy_item_requested.emit(vm.item_id, False)

    def _on_delete_selected(self) -> None:
        ids = self._selected_ids()
        if ids:
            self.delete_items_requested.emit(ids)

    def _on_context_menu(self, pos) -> None:
        idx = self.list_view.indexAt(pos)
        if not idx.isValid():
            return
        vm: HistoryItemVM | None = idx.data(HistoryListModel.VM_ROLE)
        if vm is None:
            return
        menu = QMenu(self)
        act_copy = menu.addAction("Copy to Clipboard")
        act_plain = menu.addAction("Copy as Plain Text")
        menu.addSeparator()
        act_pin = menu.addAction("Unpin" if vm.is_pinned else "Pin Item")
        act_fav = menu.addAction("Remove Favorite" if vm.is_favorite else "Add Favorite")
        act_snip = menu.addAction("Unmark Snippet" if vm.is_snippet else "Mark as Snippet")
        menu.addSeparator()
        act_del = menu.addAction("Delete")
        chosen = menu.exec(self.list_view.viewport().mapToGlobal(pos))
        if chosen is act_copy:
            self.copy_item_requested.emit(vm.item_id, False)
        elif chosen is act_plain:
            self.copy_item_requested.emit(vm.item_id, True)
        elif chosen is act_pin:
            self.update_metadata_requested.emit(vm.item_id, {"is_pinned": not vm.is_pinned})
        elif chosen is act_fav:
            self.update_metadata_requested.emit(vm.item_id, {"is_favorite": not vm.is_favorite})
        elif chosen is act_snip:
            self.update_metadata_requested.emit(vm.item_id, {"is_snippet": not vm.is_snippet})
        elif chosen is act_del:
            ids = self._selected_ids() or [vm.item_id]
            self.delete_items_requested.emit(ids)

    def refresh_theme(self) -> None:
        c = self._ds.colors
        self.empty_panel.refresh_theme(c)
        for btn in (
            self.btn_export_bak,
            self.btn_restore_bak,
            self.btn_unlock_hist,
            self.btn_new_snippet,
            self.btn_delete_selected,
            self.btn_filter_pinned,
            self.btn_filter_fav,
            self.btn_filter_snip,
            self.btn_pin,
            self.btn_fav,
            self.btn_snip,
            self.btn_copy,
        ):
            btn.refresh_icon(c)
        self.list_view.viewport().update()

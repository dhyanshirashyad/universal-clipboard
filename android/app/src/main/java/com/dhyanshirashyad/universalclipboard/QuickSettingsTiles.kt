package com.dhyanshirashyad.universalclipboard

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.widget.Toast

class ReceiveClipboardTileService : TileService() {
    private val state get() = (application as ClipboardApplication).companionState

    override fun onStartListening() {
        qsTile?.apply {
            state = if (this@ReceiveClipboardTileService.state.hasConnectedPeer()) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
            label = "Receive Clipboard"
            updateTile()
        }
    }

    override fun onClick() {
        state.pullLatest { result ->
            Toast.makeText(applicationContext, result, Toast.LENGTH_SHORT).show()
        }
    }
}

class SendClipboardTileService : TileService() {
    override fun onStartListening() {
        qsTile?.apply {
            state = Tile.STATE_INACTIVE
            label = "Send Clipboard"
            updateTile()
        }
    }

    override fun onClick() {
        val intent = Intent(this, QuickSendActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        if (Build.VERSION.SDK_INT >= 34) {
            val pending = PendingIntent.getActivity(
                this,
                1602,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            startActivityAndCollapse(pending)
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }
}

class ToggleSyncTileService : TileService() {
    private val appState get() = (application as ClipboardApplication).companionState

    override fun onStartListening() {
        refreshTile()
    }

    override fun onClick() {
        appState.pause(!appState.isPaused())
        refreshTile()
    }

    private fun refreshTile() {
        qsTile?.apply {
            val paused = appState.isPaused()
            state = if (paused) Tile.STATE_INACTIVE else Tile.STATE_ACTIVE
            label = if (paused) "Sync Paused" else "Sync Active"
            updateTile()
        }
    }
}

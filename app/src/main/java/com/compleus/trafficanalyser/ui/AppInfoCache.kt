package com.compleus.trafficanalyser.ui

import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.core.graphics.drawable.toBitmap
import com.compleus.trafficanalyser.appinfo.AppResolver
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.concurrent.ConcurrentHashMap

/** UI-side label + icon for an app UID. */
data class AppUi(val label: String, val icon: ImageBitmap?)

/** Caches resolved app labels and rasterised icons, keyed by UID. */
object AppInfoCache {

    private const val ICON_PX = 96

    private val cache = ConcurrentHashMap<Int, AppUi>()

    fun cached(uid: Int): AppUi? = cache[uid]

    suspend fun load(uid: Int): AppUi {
        cache[uid]?.let { return it }
        val info = withContext(Dispatchers.IO) {
            val label = AppResolver.appLabel(uid)
            val icon = try {
                AppResolver.loadIcon(uid)?.toBitmap(ICON_PX, ICON_PX)?.asImageBitmap()
            } catch (e: Exception) {
                null
            }
            AppUi(label, icon)
        }
        cache[uid] = info
        return info
    }
}

/** Resolves the app info for [uid] off the main thread, returning a placeholder first. */
@Composable
fun rememberAppUi(uid: Int): AppUi {
    var state by remember(uid) {
        mutableStateOf(
            AppInfoCache.cached(uid) ?: AppUi(if (uid < 0) "Inconnu" else "…", null),
        )
    }
    LaunchedEffect(uid) {
        state = AppInfoCache.load(uid)
    }
    return state
}

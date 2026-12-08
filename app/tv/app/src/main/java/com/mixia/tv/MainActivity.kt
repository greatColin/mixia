package com.mixia.tv

import android.app.Activity
import android.app.AlertDialog
import android.content.Context
import android.content.SharedPreferences
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.KeyEvent
import android.view.View
import android.view.WindowManager
import android.webkit.SslErrorHandler
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.TextView
import android.widget.Toast

/**
 * 密匣电视端: 一个 Activity + 一个全屏 WebView, 打开就是电视版网页(/tv)。
 * 电视装不了浏览器, 所以壳子自己带 WebView; 片库、解密、播放都在服务器那头。
 * 方向键/确定/返回都由网页里的电视导航接住(WebView 原生透传, 这里不用再转一遍)。
 */
class MainActivity : Activity() {

    private lateinit var webView: WebView
    private lateinit var prefs: SharedPreferences
    private lateinit var errorView: TextView

    companion object {
        private const val PREFS = "mixia"
        private const val KEY_URL = "server_url"
        private const val KEY_TRUSTED_HOST = "trusted_host"
        // 第一次填地址时的提示值, 改成自己家的实际地址
        private const val DEFAULT_URL = "http://192.168.1.2:8090"
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        prefs = getSharedPreferences(PREFS, Context.MODE_PRIVATE)

        val root = FrameLayout(this)
        webView = WebView(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
            isFocusable = true
            isFocusableInTouchMode = true
        }
        errorView = TextView(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
            text = "连不上服务器, 点一下重新输入地址"
            textSize = 24f
            gravity = android.view.Gravity.CENTER
            setBackgroundColor(0xFF07090F.toInt())
            setTextColor(0xFFE9EDF4.toInt())
            visibility = View.GONE
            setOnClickListener { showAddressDialog() }
        }
        root.addView(webView)
        root.addView(errorView)
        setContentView(root)

        webView.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            // 电视上点播放要能直接出声出画面, 不用再点一次允许
            mediaPlaybackRequiresUserGesture = false
            // 局域网 http 页面里也可能嵌 https 资源, 别拦
            mixedContentMode = android.webkit.WebSettings.MIXED_CONTENT_ALWAYS_ALLOW
        }
        webView.webViewClient = object : WebViewClient() {
            // 链接都留在壳子里, 不跳到别的浏览器
            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean = false

            override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: android.net.http.SslError) {
                val host = Uri.parse(error.url).host ?: ""
                // 自签证书只放行两种: 局域网地址, 且用户当面点过“继续”
                if (isPrivateHost(host) && prefs.getString(KEY_TRUSTED_HOST, null) == host) {
                    handler.proceed()
                    return
                }
                if (!isPrivateHost(host)) {
                    Toast.makeText(this@MainActivity, "公网地址的证书有问题, 已拦截", Toast.LENGTH_LONG).show()
                    handler.cancel()
                    return
                }
                AlertDialog.Builder(this@MainActivity)
                    .setTitle("证书是自签的")
                    .setMessage("服务器 $host 用的自签证书, 浏览器认不出来。只在自家局域网内用可以继续, 点“继续”后这台电视只信任这一个地址。")
                    .setPositiveButton("继续") { _, _ ->
                        prefs.edit().putString(KEY_TRUSTED_HOST, host).apply()
                        handler.proceed()
                    }
                    .setNegativeButton("取消") { _, _ -> handler.cancel() }
                    .setCancelable(false)
                    .show()
            }

            override fun onReceivedError(view: WebView, request: WebResourceRequest, error: WebResourceError) {
                if (request.isForMainFrame) errorView.visibility = View.VISIBLE
            }

            override fun onPageFinished(view: WebView, url: String) {
                errorView.visibility = View.GONE
            }
        }

        hideSystemUi()
        webView.requestFocus()
        val saved = prefs.getString(KEY_URL, null)
        if (saved.isNullOrBlank()) showAddressDialog() else loadServer(saved)
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) hideSystemUi()
    }

    private fun hideSystemUi() {
        // 全屏沉浸: 状态栏、导航栏都藏起来, 手指/遥控碰一下边缘才会短暂出现
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            window.insetsController?.let {
                it.hide(android.view.WindowInsets.Type.statusBars() or android.view.WindowInsets.Type.navigationBars())
                it.systemBarsBehavior =
                    android.view.WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
            }
        } else {
            @Suppress("DEPRECATION")
            window.decorView.systemUiVisibility =
                View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY or
                    View.SYSTEM_UI_FLAG_LAYOUT_STABLE or
                    View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION or
                    View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN or
                    View.SYSTEM_UI_FLAG_HIDE_NAVIGATION or
                    View.SYSTEM_UI_FLAG_FULLSCREEN
        }
    }

    private fun loadServer(base: String) {
        val url = base.trim().trimEnd('/') + "/tv"
        errorView.visibility = View.GONE
        webView.loadUrl(url)
    }

    private fun showAddressDialog() {
        val input = EditText(this).apply {
            setText(prefs.getString(KEY_URL, null) ?: DEFAULT_URL)
            hint = "例如 http://192.168.1.2:8090"
            inputType = android.text.InputType.TYPE_CLASS_TEXT or
                android.text.InputType.TYPE_TEXT_VARIATION_URI
        }
        AlertDialog.Builder(this)
            .setTitle("服务器地址")
            .setMessage("填家里那台跑 mixia 服务的电脑地址(和电视同一个 Wi-Fi)。")
            .setView(input)
            .setPositiveButton("打开") { _, _ ->
                val url = input.text.toString().trim()
                if (url.isBlank()) {
                    Toast.makeText(this, "地址不能为空", Toast.LENGTH_SHORT).show()
                    return@setPositiveButton
                }
                prefs.edit().putString(KEY_URL, url).apply()
                loadServer(url)
            }
            .setNegativeButton("取消", null)
            .setCancelable(false)
            .show()
    }

    override fun onKeyDown(keyCode: Int, event: KeyEvent): Boolean {
        return when (keyCode) {
            // 菜单键: 改服务器地址
            KeyEvent.KEYCODE_MENU -> {
                showAddressDialog()
                true
            }
            // 返回键: 网页能回就回, 回到头了再按才退出
            KeyEvent.KEYCODE_BACK -> {
                if (webView.canGoBack()) {
                    webView.goBack()
                    true
                } else {
                    super.onKeyDown(keyCode, event)
                }
            }
            // 方向键 / 确定键一律交给 WebView, 网页里的电视导航会接住
            else -> super.onKeyDown(keyCode, event)
        }
    }

    companion object {
        /** 只认局域网地址: 10.x、172.16-31.x、192.168.x、localhost。公网一律不认。 */
        fun isPrivateHost(host: String): Boolean {
            if (host == "localhost" || host == "127.0.0.1" || host == "::1") return true
            if (host.startsWith("10.") || host.startsWith("192.168.")) return true
            if (host.startsWith("172.")) {
                val second = host.removePrefix("172.").substringBefore('.').toIntOrNull()
                if (second != null && second in 16..31) return true
            }
            return false
        }
    }
}

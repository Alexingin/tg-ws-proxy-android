package com.amurcanov.tgwsproxy

import com.sun.jna.Library
import com.sun.jna.Native
import com.sun.jna.Pointer

interface ProxyLibrary : Library {
    companion object {
        val INSTANCE = Native.load("tgwsproxy", ProxyLibrary::class.java) as ProxyLibrary
    }

    fun StartProxy(host: String, port: Int, dcIps: String, secret: String, verbose: Int): Int
    fun StopProxy(): Int
    fun ResetNetworkState(): Int
    fun GetClientIdleSeconds(): Int
    fun GetActiveConnections(): Int
    fun GetTrafficBytes(): Long
    fun SetCfH2Media(v: Int)
    fun SetCellularNetwork(v: Int)
    fun SetNetworkKey(key: String)
    fun GetBadHandshakes(): Long
    fun GetGoodConnections(): Long
    fun SetPoolSize(size: Int)
    fun SetBufferSizeKb(kb: Int)
    fun SetCfProxyCacheDir(cacheDir: String)
    fun SetCfProxyConfig(enabled: Int, priority: Int, userDomain: String)
    fun SetCfWorkerDomains(domains: String)
    fun SetFakeTlsDomain(domain: String)
    fun SetDisableSecure(v: Int)
    fun SetForceTestDc(v: Int)
    fun SetProxyProtocol(v: Int)
    fun GetSecretWithPrefix(): Pointer?
    fun GetStats(): Pointer?
    fun FreeString(p: Pointer)
}

object NativeProxy {
    fun startProxy(host: String, port: Int, dcIps: String, secret: String, verbose: Int): Int {
        return ProxyLibrary.INSTANCE.StartProxy(host, port, dcIps, secret, verbose)
    }

    fun stopProxy(): Int {
        return ProxyLibrary.INSTANCE.StopProxy()
    }

    /** Сброс блокировок и пула после смены сети / пробуждения. 0 = ок, -1 = прокси не запущен. */
    fun resetNetworkState(): Int {
        return ProxyLibrary.INSTANCE.ResetNetworkState()
    }

    /** Секунд без новых подключений Telegram; -1 — прокси не запущен. */
    fun clientIdleSeconds(): Int = ProxyLibrary.INSTANCE.GetClientIdleSeconds()

    fun activeConnections(): Int = ProxyLibrary.INSTANCE.GetActiveConnections()

    fun trafficBytes(): Long = ProxyLibrary.INSTANCE.GetTrafficBytes()

    fun setCfH2Media(enabled: Boolean) = ProxyLibrary.INSTANCE.SetCfH2Media(if (enabled) 1 else 0)

    fun setCellularNetwork(cellular: Boolean) = ProxyLibrary.INSTANCE.SetCellularNetwork(if (cellular) 1 else 0)

    /** В какой сети телефон: движок помнит, что в ней работает. Вызывать до старта и сброса. */
    fun setNetworkKey(key: String) = ProxyLibrary.INSTANCE.SetNetworkKey(key)

    fun badHandshakes(): Long = ProxyLibrary.INSTANCE.GetBadHandshakes()

    fun goodConnections(): Long = ProxyLibrary.INSTANCE.GetGoodConnections()

    fun setPoolSize(size: Int) {
        ProxyLibrary.INSTANCE.SetPoolSize(size)
    }

    fun setBufferSizeKb(kb: Int) {
        ProxyLibrary.INSTANCE.SetBufferSizeKb(kb)
    }

    fun setCfProxyCacheDir(cacheDir: String) {
        ProxyLibrary.INSTANCE.SetCfProxyCacheDir(cacheDir)
    }

    fun setCfProxyConfig(enabled: Boolean, priority: Boolean, userDomain: String) {
        ProxyLibrary.INSTANCE.SetCfProxyConfig(
            if (enabled) 1 else 0,
            if (priority) 1 else 0,
            userDomain
        )
    }

    fun setCfWorkerDomains(domains: String) {
        ProxyLibrary.INSTANCE.SetCfWorkerDomains(domains)
    }

    fun setFakeTlsDomain(domain: String) {
        ProxyLibrary.INSTANCE.SetFakeTlsDomain(domain)
    }

    fun setDisableSecure(v: Boolean) {
        ProxyLibrary.INSTANCE.SetDisableSecure(if (v) 1 else 0)
    }

    fun setForceTestDc(v: Boolean) {
        ProxyLibrary.INSTANCE.SetForceTestDc(if (v) 1 else 0)
    }

    fun setProxyProtocol(v: Boolean) {
        ProxyLibrary.INSTANCE.SetProxyProtocol(if (v) 1 else 0)
    }

    /** Returns the full secret with correct prefix (dd or ee+domain_hex) */
    fun getSecretWithPrefix(): String? {
        val ptr = ProxyLibrary.INSTANCE.GetSecretWithPrefix() ?: return null
        val res = ptr.getString(0)
        ProxyLibrary.INSTANCE.FreeString(ptr)
        return res
    }

    fun getStats(): String? {
        val ptr = ProxyLibrary.INSTANCE.GetStats() ?: return null
        val res = ptr.getString(0)
        ProxyLibrary.INSTANCE.FreeString(ptr)
        return res
    }
}
